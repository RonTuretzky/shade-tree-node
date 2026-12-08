#!/usr/bin/env python3
"""Bench step: mark a board as on the bench, give it consent to bond, fund its wallet, wait
until it is registered, and say whether it is ready to ship.

Run with the board on USB, in setup mode, on the bench Wi-Fi (README.md, "Bench procedure").
One board and one funding key file at a time. Safe to re-run at any point: every step first
looks at what is already done, on the board and on chain. A board may be handed over only if
the run ends with `READY TO SHIP`; every other ending exits non-zero and says what state the
board is in and what to do.

    uv run --with pyserial --with eth-account tools/prefund.py --board esp32s3 --port /dev/cu.usbmodem101 \\
        --label heltec-1 --amount 0.0025 --fund --key-file funding.json
    # through a running `capture.py --input-fifo` (one program per port)
    uv run --with pyserial --with eth-account tools/prefund.py --fifo heltec.fifo --log heltec.log \\
        --label heltec-1 --amount 0.0025 --fund --key-file funding.json

Steps:
 1. Two different Sepolia endpoints (`--rpc`, `--rpc2`): both must say chain 11155111 and both
    must read the registry's `BOND()` as 0.001 ETH (`EXPECTED_BOND`, the figure the firmware is
    built for); anything else is refused.
 2. `status` over the console (complete lines only): the board must be in setup mode.
 3. `set bench 1` (no field deadline while the bench works on it; the firmware lets the mark
    lapse by itself, see README.md), then consent (`set bond_ok 1`) unless already registered.
    The board makes its wallet key and stores its address; the address is checked (40 hex
    digits, EIP-55 checksum, not zero, not the registry) before any use.
 4. The amount: `--amount`, or by default the bond plus three bond tries at the board's fee
    ceiling (0.001 + 3 x 0.0005 = 0.0025 ETH). Never more than `MAX_AMOUNT` (0.01 ETH), whatever
    the flags; above twice the default only with `--allow-amount` repeating the same figure;
    never less than one bond try.
 5. Funding, only with `--fund` (see `fund`). Before deciding, every recorded transfer to the
    address, from any funding wallet, is looked up on chain: pending, or not seen with its
    nonce unused, means nothing more is sent; mined and failed is reported (and the next run
    sends anew); mined and succeeded means the balance is read only from a block that includes
    it. An address the registry shows as staked or exiting is not funded. The transfer's gas is
    the larger of the two endpoints' estimates plus 20 %, at most `MAX_TRANSFER_GAS`; its fee is
    at most `MAX_TRANSFER_FEE`, and never below the floors.
 6. Wait (`--wait` seconds, default 1800): the funding transfer's receipt (a failed one ends the
    run: `funding transfer failed on chain: out of gas`), then the board until it says
    `registration=done` or `failed`; then `unset bench`.
 7. Ready to ship only if: `registration=done`, `consent=0`, `bench=0`, `deferred=0`, and
    `isStaked` true on both endpoints.
 8. One line in the ledger (`--ledger`): date, label, wallet, onion, funding tx, bond tx,
    result. No secrets anywhere (intents, ledger, lock files hold addresses and hashes only).
"""
import argparse
import datetime
import fcntl
import json
import os
import re
import stat
import sys
import time
import urllib.request
from decimal import Decimal

CHAIN_ID = 11_155_111
REGISTRY = "0x94eced0c1c7a8793a5c901c8c1995c8e7039a868"
ZERO = "0x" + "0" * 40
RPC_URLS = ["https://ethereum-sepolia-rpc.publicnode.com", "https://rpc.sepolia.ethpandaops.io"]
SEL_IS_STAKED = "6177fd18"  # isStaked(address)
SEL_STAKES = "16934fc4"  # stakes(address)
SEL_BOND = "c1c1d218"  # BOND()
ETH = 10**18
GWEI = 10**9
# The bond the firmware is built for (crates/setup network). The registry must say the same.
EXPECTED_BOND = 1_000_000_000_000_000  # 0.001 ETH
# The board's own fee ceiling per bond transaction (crates/setup/src/network.rs FEE_CEILING_WEI)
# and the bond tries it may make (MAX_BOND_TRIES).
BOARD_FEE_CEILING = 500_000_000_000_000  # 0.0005 ETH
BOARD_TRIES = 3
DEFAULT_AMOUNT = EXPECTED_BOND + BOARD_TRIES * BOARD_FEE_CEILING  # 0.0025 ETH
# Never sent, whatever the flags or the chain say: four times the default.
MAX_AMOUNT = 10 * EXPECTED_BOND  # 0.01 ETH
# Gas for the funding transfer. A plain transfer to an address that has never been used cost
# about 205,000 gas on Sepolia on 2026-12-07 (eth_estimateGas 204,600 to 207,391 on two
# endpoints; 21,000 to an existing address), not the classic 21,000: the estimate is used, plus
# 20 %, and never more than this cap (about 1.45 times the measured figure), so an endpoint that
# lies about the estimate cannot make the tool sign for an unbounded fee.
GAS_MARGIN = Decimal("1.2")
MAX_TRANSFER_GAS = 300_000
# The most one funding transfer may cost in fees: 0.0002 ETH. At the cap of 300,000 gas that is
# 0.67 gwei per gas; the fee cap signed is twice the base fee plus the tip, so the tool sends
# while the base fee is up to about 0.28 gwei and waits above it (Sepolia's base fee was 0.00066
# gwei on 2026-12-07).
MAX_TRANSFER_FEE = 200_000_000_000_000
# Floors and caps for the per-gas prices, so a quote of 0 (or an absurd one) is never signed.
MIN_TIP = 1_000_000  # 0.001 gwei
MAX_TIP = 100_000_000  # 0.1 gwei
MIN_MAX_FEE = 10_000_000  # 0.01 gwei
STATE_DIR = os.path.expanduser("~/.shadenet-prefund")
ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


def log(msg):
    print(f"[prefund] {msg}", flush=True)


def eth(wei):
    return f"{Decimal(wei) / Decimal(ETH):f}"


class Stop(Exception):
    """Ends the run without READY TO SHIP: `what` is the reason, the board's state follows."""


def checked_address(text):
    """The address if it is 40 hex digits with a valid EIP-55 checksum and not the zero address
    or the registry, else None."""
    from eth_utils import to_checksum_address
    if not isinstance(text, str) or not ADDRESS_RE.match(text):
        return None
    if text.lower() in (ZERO, REGISTRY):
        return None
    return text if to_checksum_address(text) == text else None


# ---------------------------------------------------------------------------------------------
# The board's console (complete lines only)


def console_reply(rows, cmd):
    for row in rows:
        if row.startswith(b"CONSOLE") and (f"cmd={cmd}".encode() in row or b" error" in row):
            return row.decode(errors="replace").strip()
    return None


class DirectConsole:
    def __init__(self, board, port):
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import board as boards
        if port is None:
            port = boards.find_port(board)
        boards.check_port(board, port)
        log(f"console: {board} on {port}")
        self.port = boards.open_port(board, port, 115200)

    def command(self, line, cmd, timeout=8.0):
        self.port.reset_input_buffer()
        self.port.write(line.encode() + b"\n")
        self.port.flush()
        deadline, seen = time.time() + timeout, b""
        while time.time() < deadline:
            seen += self.port.read(512)
            # Only lines that ended: the last piece may still be arriving.
            found = console_reply(seen.split(b"\n")[:-1], cmd)
            if found:
                return found
        return None


class CaptureConsole:
    """Through `capture.py --input-fifo`: write to the FIFO, read the reply from its log."""

    def __init__(self, fifo, logfile):
        if not os.path.exists(fifo):
            raise SystemExit(f"{fifo} does not exist: is capture.py running with --input-fifo?")
        self.fifo, self.logfile = fifo, logfile
        log(f"console: through {fifo}, replies from {logfile}")

    def command(self, line, cmd, timeout=8.0):
        start = os.path.getsize(self.logfile)
        fd = os.open(self.fifo, os.O_WRONLY | os.O_NONBLOCK)
        try:
            os.write(fd, line.encode() + b"\n")
        finally:
            os.close(fd)
        deadline = time.time() + timeout
        while time.time() < deadline:
            time.sleep(0.3)
            with open(self.logfile, "rb") as f:
                f.seek(start)
                found = console_reply(f.read().split(b"\n")[:-1], cmd)
            if found:
                return found
        return None


def parse_status(line):
    """`CONSOLE ok cmd=status mode=setup onion=.. wallet=.. registration=.. ... tx=0x..`. The
    FIRST occurrence of a key counts: the board's own fields come first, and text further on
    (a reason) cannot override them."""
    fields = {}
    for key, value in re.findall(r'(\w+)=("[^"]*"|\S+)', line):
        fields.setdefault(key, value.strip('"'))
    return fields


def status(console):
    reply = console.command("status", "status")
    if not reply:
        raise Stop("the board's console did not answer `status` (is the firmware with setup "
                   "mode running, and nothing else holding the port?)")
    if " error" in reply or "cmd=status" not in reply:
        raise Stop(f"the board refused `status`: {reply}")
    st = parse_status(reply)
    for key in ("mode", "registration"):
        if key not in st and not (key == "registration" and st.get("mode") == "node"):
            raise Stop(f"incomplete status line (no {key}): {reply}")
    return st


def set_setting(console, key, value=None):
    line = f"set {key} {value}" if value is not None else f"unset {key}"
    reply = console.command(line, "set" if value is not None else "unset")
    if not reply or " error" in reply:
        raise Stop(f"the board did not accept `{line.split()[0]} {key}`: {reply}")


# ---------------------------------------------------------------------------------------------
# Sepolia


class Rpc:
    def __init__(self, url):
        self.url, self.id = url, 0

    def call(self, method, params):
        self.id += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self.id, "method": method, "params": params}).encode()
        req = urllib.request.Request(self.url, body, {"Content-Type": "application/json",
                                                      "User-Agent": "shadenet-prefund"})
        with urllib.request.urlopen(req, timeout=20) as r:
            reply = json.load(r)
        if "error" in reply:
            raise RuntimeError(f"{method}: {reply['error']}")
        return reply["result"]

    def chain_id(self):
        return int(self.call("eth_chainId", []), 16)

    def block_number(self):
        return int(self.call("eth_blockNumber", []), 16)

    def word(self, data):
        return int(self.call("eth_call", [{"to": REGISTRY, "data": data}, "latest"])[:66], 16)

    def address_word(self, selector, address):
        return self.word("0x" + selector + address.lower().removeprefix("0x").rjust(64, "0"))

    def bond(self):
        return self.word("0x" + SEL_BOND)

    def chain_view(self, address):
        staked = self.address_word(SEL_IS_STAKED, address) != 0
        stake = self.address_word(SEL_STAKES, address)
        latest = int(self.call("eth_getBalance", [address, "latest"]), 16)
        try:  # the pending state includes transfers still in the endpoint's pool
            pending = int(self.call("eth_getBalance", [address, "pending"]), 16)
        except Exception:
            pending = latest
        return {
            "balance": max(latest, pending),
            "staked": staked,
            "stake": stake,
            # A bond still held while isStaked says no: the operator is exiting.
            "exiting": stake != 0 and not staked,
        }

    def estimate_transfer(self, sender, to, value):
        return int(self.call("eth_estimateGas", [{"from": sender, "to": to, "value": hex(value)}]), 16)


# ---------------------------------------------------------------------------------------------
# Ledger and intents


def ledger_append(path, row):
    new = not os.path.exists(path)
    with open(path, "a") as f:
        if new:
            f.write("# date\tlabel\twallet\tonion\tfunding_tx\tbond_tx\tresult\n")
        f.write("\t".join(row) + "\n")
        f.flush()
        os.fsync(f.fileno())


def now():
    return datetime.datetime.now().isoformat(timespec="seconds")


def intents_path(state_dir):
    return os.path.join(state_dir, "intents.jsonl")


def read_intents(state_dir):
    path = intents_path(state_dir)
    if not os.path.exists(path):
        return []
    out = []
    with open(path) as f:
        for line in f:
            try:
                out.append(json.loads(line))
            except ValueError:
                pass  # a line cut by a crash is not an intent that was broadcast
    return out


def record_intent(state_dir, intent):
    """Durably, before the broadcast: a lost reply or a crash after this cannot lead to a
    second transfer, because every later run looks the hash up on chain first."""
    fd = os.open(intents_path(state_dir), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a") as f:
        f.write(json.dumps(intent) + "\n")
        f.flush()
        os.fsync(f.fileno())


def receipt_of(rpc, tx_hash):
    """None while not mined, else (ok, gas_used, gas_limit, block)."""
    receipt = rpc.call("eth_getTransactionReceipt", [tx_hash])
    if receipt is None:
        return None
    tx = rpc.call("eth_getTransactionByHash", [tx_hash]) or {}
    return (int(receipt["status"], 16) == 1, int(receipt["gasUsed"], 16),
            int(tx.get("gas", "0x0"), 16), int(receipt["blockNumber"], 16))


def failure_words(gas_used, gas_limit):
    return "out of gas" if gas_limit and gas_used >= gas_limit else "reverted"


def intents_to(rpc, intents, address):
    """What the recorded transfers to `address`, from any funding wallet, allow now:
    ("pending", it): on chain, not mined: nothing more may be sent;
    ("unseen", it): never seen and its funder's nonce still unused: it may still arrive (the
        same funder signs again at that nonce; another funder must wait);
    ("mined", block): the highest block holding a successful one, so the balance is read
        from at least there;
    failed ones are reported and otherwise ignored."""
    newest_block = 0
    for it in intents:
        if it["to"].lower() != address.lower():
            continue
        tx = rpc.call("eth_getTransactionByHash", [it["hash"]])
        if tx is None:
            funder_nonce = int(rpc.call("eth_getTransactionCount", [it["from"], "latest"]), 16)
            if it["nonce"] >= funder_nonce:
                return "unseen", it
            continue
        got = receipt_of(rpc, it["hash"])
        if got is None:
            return "pending", it
        ok, used, limit, block = got
        if ok:
            newest_block = max(newest_block, block)
        else:
            log(f"an earlier funding transfer {it['hash']} failed on chain: "
                f"{failure_words(used, limit)} ({used} gas used); it moved no ETH")
    return ("mined", newest_block) if newest_block else (None, None)


def intents_both(rpcs, intents, address):
    """`intents_to` asked of every endpoint. They must agree; if they do not (one has forgotten
    a transfer the other sees, one still lags), the answer is ("disagree", details) and nothing
    is sent."""
    answers = [intents_to(r, intents, address) for r in rpcs]
    kinds = {a[0] for a in answers}
    if len(kinds) == 1:
        if answers[0][0] == "mined":
            return "mined", max(a[1] for a in answers)
        return answers[0]
    return "disagree", ", ".join(f"{r.url}: {a[0] or 'nothing'}" for r, a in zip(rpcs, answers))


def wallet_view(rpcs, address):
    """The wallet as every endpoint sees it: the LARGEST balance (latest or pending), staked or
    exiting if any endpoint says so. A forgetful endpoint can then only make the tool send less,
    never more."""
    views = [r.chain_view(address) for r in rpcs]
    return {
        "balance": max(v["balance"] for v in views),
        "staked": any(v["staked"] for v in views),
        "stake": max(v["stake"] for v in views),
        "exiting": any(v["exiting"] for v in views),
    }


# ---------------------------------------------------------------------------------------------
# Funding


def load_key(path):
    mode = os.stat(path).st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise Stop(f"{path} is readable by group or others (mode {oct(mode & 0o777)}); "
                   "chmod 600 it first")
    with open(path) as f:
        return json.load(f)["private_key"]


def funder_address(args):
    """The funding wallet's address (the key is read, used for this, and dropped)."""
    from eth_account import Account
    return Account.from_key(load_key(args.key_file)).address


def endpoint_host(url):
    """host:port of an endpoint URL, for telling two endpoints apart."""
    from urllib.parse import urlsplit
    parts = urlsplit(url.strip())
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return f"{(parts.hostname or '').lower()}:{port}"


def transfer_gas(rpcs, funder, address, value):
    """The larger of both endpoints' estimates plus the margin; refused above the cap or if an
    endpoint cannot estimate (a transfer that would fail is better not sent)."""
    estimates = []
    for rpc in rpcs:
        try:
            estimates.append(rpc.estimate_transfer(funder, address, value))
        except Exception as e:
            raise Stop(f"{rpc.url} could not estimate the transfer's gas ({e}); nothing sent")
    gas = int(Decimal(max(estimates)) * GAS_MARGIN)
    log(f"gas estimates {estimates}: signing for {gas}")
    if gas > MAX_TRANSFER_GAS:
        raise Stop(f"the transfer would need {gas} gas, over the tool's cap of {MAX_TRANSFER_GAS}; "
                   "nothing sent")
    return max(gas, 21_000)


def fund(rpcs, key_file, address, shortfall, label, state_dir):
    """Send `shortfall` wei to `address`, at most once, whatever happens to this run."""
    from eth_account import Account

    rpc = rpcs[0]
    account = Account.from_key(load_key(key_file))
    funder = account.address
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    lock = open(os.path.join(state_dir, f"{funder.lower()}.lock"), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise Stop(f"another prefund run is using the funding wallet {funder}; wait for it")
    try:
        latest = int(rpc.call("eth_getTransactionCount", [funder, "latest"]), 16)
        pending = int(rpc.call("eth_getTransactionCount", [funder, "pending"]), 16)
        state, earlier = intents_both(rpcs, read_intents(state_dir), address)
        if state == "disagree":
            raise Stop(f"the endpoints disagree about earlier transfers to this address ({earlier}); "
                       "nothing sent, run again later")
        if state == "pending":
            log(f"a transfer to this address is on its way: {earlier['hash']}; not sending another")
            return earlier["hash"]
        if state == "unseen" and earlier["from"].lower() != funder.lower():
            raise Stop(f"a transfer to this address from another funding wallet ({earlier['from']}, "
                       f"{earlier['hash']}) is not seen yet and could still arrive; nothing sent")
        if state == "unseen" and earlier["nonce"] != latest:
            raise Stop(f"a recorded transfer {earlier['hash']} at nonce {earlier['nonce']} is "
                       f"not seen and the funder is at nonce {latest}; check it by hand")
        if state == "unseen":
            log(f"recorded transfer {earlier['hash']} was never seen; signing again at the same "
                f"nonce {latest}, so at most one of them can be mined")
        if pending != latest:
            raise Stop(f"the funding wallet has {pending - latest} transaction(s) pending; "
                       "wait until they are mined, then run again")
        gas = transfer_gas(rpcs, funder, address, shortfall)
        base = int(rpc.call("eth_getBlockByNumber", ["latest", False])["baseFeePerGas"], 16)
        tip = min(max(int(rpc.call("eth_maxPriorityFeePerGas", []), 16), MIN_TIP), MAX_TIP)
        max_fee = max(2 * base + tip, MIN_MAX_FEE)
        if gas * max_fee > MAX_TRANSFER_FEE:
            raise Stop(f"fees are high: this transfer could cost {eth(gas * max_fee)} ETH in fees, "
                       f"over the limit of {eth(MAX_TRANSFER_FEE)}; nothing sent, try later")
        balance = int(rpc.call("eth_getBalance", [funder, "latest"]), 16)
        cost = shortfall + gas * max_fee
        log(f"funding wallet {funder}: {eth(balance)} ETH; this transfer: {eth(shortfall)} ETH "
            f"plus at most {eth(gas * max_fee)} ETH in fees ({gas} gas)")
        if balance < cost:
            raise Stop("the funding wallet does not hold enough; nothing sent")
        tx = {"type": 2, "chainId": CHAIN_ID, "nonce": latest, "to": address, "value": shortfall,
              "gas": gas, "maxFeePerGas": max_fee, "maxPriorityFeePerGas": tip, "data": b""}
        signed = account.sign_transaction(tx)
        raw = bytes(getattr(signed, "raw_transaction", None) or signed.rawTransaction)
        tx_hash = "0x" + bytes(signed.hash).hex().removeprefix("0x")
        record_intent(state_dir, {"time": now(), "label": label, "from": funder, "to": address,
                                  "value": shortfall, "nonce": latest, "gas": gas, "hash": tx_hash})
        try:
            rpc.call("eth_sendRawTransaction", ["0x" + raw.hex()])
        except Exception as e:  # recorded: the next run finds it on chain or reuses the nonce
            log(f"the broadcast reported an error ({e}); the intent is recorded, run again to check")
        return tx_hash
    finally:
        lock.close()


def balance_after(rpcs, address, block, timeout=60):
    """The largest balance over the endpoints, each read only once its latest block includes
    `block` (the block holding a mined transfer)."""
    balances = []
    for rpc in rpcs:
        deadline = time.time() + timeout
        while block and rpc.block_number() < block:
            if time.time() > deadline:
                raise Stop(f"{rpc.url} is still behind block {block}, which holds a funding transfer")
            time.sleep(2)
        balances.append(int(rpc.call("eth_getBalance", [address, "latest"]), 16))
    return max(balances)


# ---------------------------------------------------------------------------------------------


def ship_ready(st, rpcs, address):
    """What is missing before the board may go to someone, or [] if nothing."""
    missing = []
    if st.get("registration") != "done":
        missing.append(f"registration is {st.get('registration')}, not done")
    if st.get("consent") != "0":
        missing.append("consent (bond_ok) is still stored")
    if st.get("bench") != "0":
        missing.append("the bench mark is still set")
    if st.get("deferred", "0") != "0":
        missing.append("registration was deferred to the bench (reg_deferred)")
    if (st.get("operator") or "").lower() != address.lower():
        missing.append(f"the stored operator ({st.get('operator')}) is not the board's wallet")
    if st.get("operator_sig") != "ok":
        missing.append(f"the operator signature does not check out for this onion "
                       f"(operator_sig={st.get('operator_sig')})")
    for rpc in rpcs:
        try:
            if not rpc.chain_view(address)["staked"]:
                missing.append(f"{rpc.url} does not say isStaked")
        except Exception as e:
            missing.append(f"{rpc.url} could not be asked ({e})")
    return missing


def board_state_line(console):
    """The board's state, read now, and what it means, for the last line of a run that did not
    end ready to ship."""
    try:
        st = status(console)
    except Exception as e:
        return f"the board's state could not be read ({e})"
    line = (f"board now: mode={st.get('mode')} registration={st.get('registration')} "
            f"consent={st.get('consent')} bench={st.get('bench')} deferred={st.get('deferred', '0')} "
            f"wallet={st.get('wallet')}")
    if st.get("mode") == "node":
        meaning = "it runs as a node."
    elif st.get("deferred", "0") != "0" or st.get("registration") == "deferred":
        meaning = "it deferred registration and will run as an unlisted node: `set bench 1`, `reboot`, run this again."
    elif st.get("bench") == "1":
        meaning = ("it stays in setup mode on the bench (the mark lapses by itself after 12 hours or "
                   "10 boots). Fix the cause above and run this again, or `unset bench` and "
                   "`unset bond_ok` before it leaves the bench.")
    elif st.get("consent") == "1":
        meaning = "consent is stored without the bench mark: in the field it would give up after its deadline."
    else:
        meaning = "nothing pending on the board."
    return f"{line} -> {meaning}"


def verify_node(args, console, st, rpcs):
    """A board running as a node: only verify and report, never change anything on it (no
    bench mark, no consent, nothing sent). Registered means operator and operator_sig stored,
    no bond record, plus everything `ship_ready` asks."""
    address = checked_address(st.get("wallet"))
    if address is None:
        raise Stop(f"the node reports no valid wallet (wallet={st.get('wallet')}); it is not "
                   "registered. To register it, send `setup` on its console and run this again")
    registered = st.get("bond_tx") == "0" and (st.get("operator") or "none") != "none"
    view = {**st, "registration": "done" if registered else "not registered"}
    missing = ship_ready(view, rpcs, address)
    result = "ready_to_ship" if not missing else "not_ready:" + "; ".join(missing)
    ledger_append(args.ledger, [now(), args.label, address, st.get("onion", "?"), "", "", result])
    log(f"node mode, verified without changing anything: result: {result} (ledger: {args.ledger})")
    if result == "ready_to_ship":
        log("READY TO SHIP. (Before it goes out: `wifi-clear` then `reboot` on the console.)")
        return 0
    raise Stop(result)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--board", choices=["esp32", "esp32s3"], default="esp32")
    ap.add_argument("--port", help="serial port (default: tools/board.py's choice for --board)")
    ap.add_argument("--fifo", help="talk through capture.py --input-fifo (with --log)")
    ap.add_argument("--log", help="the log file that capture.py writes (with --fifo)")
    ap.add_argument("--label", required=True, help="a name for this board in the ledger")
    ap.add_argument("--rpc", default=RPC_URLS[0])
    ap.add_argument("--rpc2", default=RPC_URLS[1], help="a second, different endpoint")
    ap.add_argument("--amount", help="ETH the board's wallet should hold (default: bond + 3 x fee ceiling)")
    ap.add_argument("--allow-amount", help="repeat --amount here to allow more than twice the default")
    ap.add_argument("--fund", action="store_true", help="send the shortfall from the funding wallet")
    ap.add_argument("--key-file", help="funding wallet: JSON with a private_key field (with --fund)")
    ap.add_argument("--wait", type=float, default=1800, help="seconds to wait for registration (0: none)")
    ap.add_argument("--poll", type=float, default=10, help="seconds between checks while waiting")
    ap.add_argument("--ledger", default="prefund-ledger.tsv")
    ap.add_argument("--state-dir", default=STATE_DIR, help="intents and locks (default ~/.shadenet-prefund)")
    args = ap.parse_args()
    try:
        result = run(args)
    except Stop as e:
        result = None
        reason = str(e)
    except Exception as e:  # an endpoint dying mid-wait, a malformed reply or key file, ...
        result = None
        reason = f"unexpected error: {type(e).__name__}: {e}"
    if result is not None:
        return result
    # Not ready to ship: say why, what the board is left in, and what to do.
    log(f"STOPPED: {reason}")
    console = getattr(args, "_console", None)
    if console is not None:
        log("NOT READY TO SHIP. " + board_state_line(console))
    else:
        log("NOT READY TO SHIP. Nothing was changed on the board.")
    return 1


def run(args):
    if args.fund and not args.key_file:
        raise Stop("--fund needs --key-file")
    if args.fund:
        load_key(args.key_file)  # refuse a loosely protected key before touching the board
    if endpoint_host(args.rpc) == endpoint_host(args.rpc2):
        raise Stop("--rpc and --rpc2 must be two different endpoints (different hosts)")
    rpcs = [Rpc(args.rpc), Rpc(args.rpc2)]
    rpc = rpcs[0]
    for r in rpcs:
        chain_id = r.chain_id()
        if chain_id != CHAIN_ID:
            raise Stop(f"{r.url} is chain {chain_id}, not Sepolia ({CHAIN_ID}); nothing done")
        bond = r.bond()
        if bond != EXPECTED_BOND:
            raise Stop(f"{r.url} reads the registry's bond as {eth(bond)} ETH, not the "
                       f"{eth(EXPECTED_BOND)} the firmware is built for; nothing done")
    amount = int(Decimal(args.amount) * ETH) if args.amount else DEFAULT_AMOUNT
    if amount > MAX_AMOUNT:
        raise Stop(f"{eth(amount)} ETH is over the tool's absolute cap of {eth(MAX_AMOUNT)}")
    if amount > 2 * DEFAULT_AMOUNT and (args.allow_amount is None
                                        or Decimal(args.allow_amount) * ETH != amount):
        raise Stop(f"{eth(amount)} ETH is more than twice the default {eth(DEFAULT_AMOUNT)}; repeat "
                   "the exact amount with --allow-amount to send it anyway")
    if amount < EXPECTED_BOND + BOARD_FEE_CEILING:
        raise Stop(f"{eth(amount)} ETH is less than one bond try needs "
                   f"({eth(EXPECTED_BOND + BOARD_FEE_CEILING)}); nothing done")

    console = CaptureConsole(args.fifo, args.log) if args.fifo else DirectConsole(args.board, args.port)
    args._console = console
    st = status(console)
    if st.get("mode") == "node":
        return verify_node(args, console, st, rpcs)
    if st.get("mode") != "setup":
        raise Stop(f"the board reports mode={st.get('mode')}; nothing done")
    onion = st.get("onion", "?")
    log(f"board onion={onion} wallet={st.get('wallet')} registration={st.get('registration')} "
        f"consent={st.get('consent')} bench={st.get('bench')}")

    registered = st.get("registration") == "done"
    if st.get("registration") == "deferred" and st.get("bench") == "1":
        raise Stop("the board deferred registration in the field and the bench mark is now set: "
                   "send `reboot` so it boots into setup mode and resumes, then run this again")
    if not registered:
        args._touched = True
        set_setting(console, "bench", "1")
        if st.get("registration") == "deferred":
            raise Stop("bench mark set on a board that deferred registration in the field: send "
                       "`reboot` so it resumes in setup mode, then run this again")
        if st.get("consent") != "1":
            set_setting(console, "bond_ok", "1")
            log("bench mark and consent stored")
        # Nothing is sent until the board itself says it has the mark and is not deferring:
        # setup mode takes a console change on its next settings check.
        settle = time.time() + 20
        st = status(console)
        while not (st.get("bench") == "1" and st.get("deferred", "0") == "0"
                   and st.get("registration") != "deferred") and time.time() < settle:
            time.sleep(1)
            st = status(console)
        if st.get("deferred", "0") != "0" or st.get("registration") == "deferred":
            raise Stop("the board is deferring registration although the bench mark was just set; "
                       "nothing sent")
        if st.get("bench") != "1":
            raise Stop("the board does not show the bench mark 20 s after it was set; nothing sent")

    deadline = time.time() + 120
    address = checked_address(st.get("wallet"))
    while address is None:
        if st.get("wallet", "").startswith("0x"):
            # A whole line (partial ones are never read) with a malformed address: a fault.
            raise Stop(f"the board reported a wallet address that is not a valid checksummed "
                       f"address ({st.get('wallet')!r}); nothing done")
        if time.time() > deadline:
            raise Stop(f"no valid wallet address after 2 minutes (status said wallet={st.get('wallet')})")
        time.sleep(3)
        st = status(console)
        address = checked_address(st.get("wallet"))
    log(f"wallet address {address}")

    view = wallet_view(rpcs, address)
    funding_tx = ""
    if view["exiting"]:
        raise Stop(f"the registry shows {address} as exiting (bond {eth(view['stake'])} held, not "
                   "staked); not funded")
    if view["staked"] or registered:
        log("already staked or registered: nothing to send")
    else:
        state, block = intents_both(rpcs, read_intents(args.state_dir), address)  # block: see below
        if state == "disagree":
            raise Stop(f"the endpoints disagree about earlier transfers to this address ({block}); "
                       "nothing sent, run again later")
        if state == "mined":
            view["balance"] = max(view["balance"], balance_after(rpcs, address, block))
        log(f"chain: balance={eth(view['balance'])} staked={view['staked']}; the wallet should "
            f"hold {eth(amount)}")
        mine = state == "unseen" and args.fund and block["from"].lower() == funder_address(args).lower()
        if state == "pending" or state == "unseen" and not mine:
            log("a recorded transfer to this address may still arrive: not sending another")
        elif view["balance"] >= amount:
            log(f"already holds {eth(view['balance'])} ETH >= {eth(amount)}: nothing to send")
        elif args.fund:
            funding_tx = fund(rpcs, args.key_file, address, amount - view["balance"], args.label,
                              args.state_dir)
            log(f"funding transaction: {funding_tx}")
            ledger_append(args.ledger, [now(), args.label, address, onion, funding_tx, "", "funding_sent"])
        else:
            log(f"SEND {eth(amount - view['balance'])} Sepolia ETH to {address} (chain {CHAIN_ID}); "
                "the board bonds by itself once it arrives")

    bond_tx = ""
    end = time.time() + args.wait
    reg = st.get("registration")
    funding_seen = False
    while True:
        if funding_tx and not funding_seen:
            got = next((g for g in (receipt_of(r, funding_tx) for r in rpcs) if g is not None), None)
            if got is not None:
                ok, used, limit, _ = got
                funding_seen = True
                if not ok:
                    words = failure_words(used, limit)
                    ledger_append(args.ledger, [now(), args.label, address, onion, funding_tx, "",
                                                f"funding_failed:{words}"])
                    raise Stop(f"funding transfer failed on chain: {words} ({used} gas used); "
                               "run again to send a new one")
                log(f"funding transfer mined ({used} gas)")
        st = status(console)
        if st.get("tx", "").startswith("0x"):
            bond_tx = st["tx"]
        reg = st.get("registration")
        view = wallet_view(rpcs, address)
        log(f"registration={reg} bond={st.get('status')} balance={eth(view['balance'])} "
            f"staked={view['staked']}" + (f" tx={bond_tx}" if bond_tx else "")
            + (f" waiting={st['waiting']}" if st.get("waiting") else "")
            + (f" why={st['why']}" if st.get("why") else ""))
        if st.get("blocked"):
            raise Stop(f"the board cannot register without help: {st['blocked']}")
        if reg == "deferred" or st.get("deferred", "0") != "0":
            raise Stop("the board deferred registration during the run")
        if reg in ("done", "failed") or time.time() >= end:
            break
        time.sleep(args.poll)

    if reg in ("done", "failed"):
        set_setting(console, "bench")  # the bench is done with it either way
        # Setup mode notices a console change on its next settings check (every few seconds,
        # seen on the board 2026-12-07: `status` right after `unset bench` still said bench=1),
        # so wait for it to show before judging.
        settle = time.time() + 20
        st = status(console)
        while st.get("bench") != "0" and time.time() < settle:
            time.sleep(1)
            st = status(console)
    if reg == "failed":
        result = "failed:" + st.get("why", "?").replace("\t", " ")
    elif reg == "done":
        missing = ship_ready(st, rpcs, address)
        result = "ready_to_ship" if not missing else "not_ready:" + "; ".join(missing)
    elif funding_tx:
        result = "funding_sent"
    else:
        result = "waiting" if args.wait else "printed_address"
    ledger_append(args.ledger, [now(), args.label, address, onion, funding_tx, bond_tx, result])
    log(f"result: {result} (ledger: {args.ledger})")
    if result == "ready_to_ship":
        log("READY TO SHIP. Next: `wifi-clear` then `reboot` on the console, so the board ships "
            "in hotspot mode.")
        return 0
    raise Stop({"waiting": "registration has not finished yet (still waiting for funds or the bond)",
                "funding_sent": "the funding transfer was sent; registration has not finished yet",
                "printed_address": "the address was printed; nothing was sent"}.get(result, result))


if __name__ == "__main__":
    sys.exit(main())
