#!/usr/bin/env python3
"""Tests for prefund.py against a fake board (a FIFO and a log, as capture.py provides them)
and two fake JSON-RPC endpoints sharing one fake chain. No board, no network.

The fake chain charges what Sepolia charged on 2026-12-07: a plain transfer to an address that
has never been used needs about 205,000 gas (21,000 to an existing one); a transfer signed for
less is mined and fails, out of gas, as the first real funding transfer did. Every transfer the
tool signs is decoded and checked: recipient, value, chain id, gas and fee bounds.

    uv run --with eth-account python3 tools/test_prefund.py
"""
import fcntl
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import rlp
from eth_account import Account
from eth_utils import keccak

HERE = os.path.dirname(os.path.abspath(__file__))
ADDRESS = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"  # EIP-55 test vector
REGISTRY = "0x94eced0c1c7a8793a5c901c8c1995c8e7039a868"
KEY = "0x" + "4c" * 32  # throwaway test keys
KEY2 = "0x" + "5d" * 32
FUNDER = Account.from_key(KEY).address
FUNDER2 = Account.from_key(KEY2).address
GWEI, MILLI = 10**9, 10**15
BOND = 1 * MILLI
DEFAULT = BOND + 3 * 500 * 10**12  # 0.0025 ETH
NEW_ACCOUNT_GAS, PLAIN_GAS = 205_000, 21_000
MAX_TRANSFER_GAS, MAX_TRANSFER_FEE = 300_000, 200 * 10**12


class Chain:
    def __init__(self, **kw):
        self.chain_id, self.staked, self.stake = 11155111, False, 0
        self.balances = {ADDRESS.lower(): 0, FUNDER.lower(): 10**18, FUNDER2.lower(): 10**18}
        self.nonces = {FUNDER.lower(): 7, FUNDER2.lower(): 0}
        self.base_fee, self.tip = GWEI // 10_000, GWEI // 100
        self.bond = {}               # per-endpoint override of BOND()
        self.estimate = None         # override of eth_estimateGas (a lying endpoint)
        self.lose_reply = False      # the broadcast lands, its reply is lost
        self.drop_broadcast = False  # the broadcast never lands, and errors
        self.auto_mine = False       # mine each transfer as soon as it arrives
        self.lag_blocks = 0          # how far behind eth_blockNumber reports (balances stale too)
        self.stale_balance = None    # what a lagging endpoint reads for the board's wallet
        self.per = {}                # per endpoint ("a"/"b"): chain_id, estimate, estimate_error, forget
        self.block = 100
        self.sent, self.txs, self.receipts = [], {}, {}
        self.__dict__.update(kw)

    def used(self, address):
        a = address.lower()
        return self.balances.get(a, 0) > 0 or self.nonces.get(a, 0) > 0

    def mine(self):
        for h, tx in list(self.txs.items()):
            if h in self.receipts:
                continue
            need = PLAIN_GAS if self.used(tx["to"]) else NEW_ACCOUNT_GAS
            ok = tx["gas"] >= need
            self.block += 1
            self.nonces[tx["from"]] = self.nonces.get(tx["from"], 0) + 1
            if ok:
                self.balances[tx["to"]] = self.balances.get(tx["to"], 0) + tx["value"]
            self.receipts[h] = {"status": hex(int(ok)), "gasUsed": hex(need if ok else tx["gas"]),
                                "blockNumber": hex(self.block)}


def decode(raw):
    """A type-2 transfer: chain id, nonce, tip, fee cap, gas, to, value."""
    assert raw[0] == 2
    f = rlp.decode(raw[1:])
    num = lambda b: int.from_bytes(b, "big")
    return {"chain_id": num(f[0]), "nonce": num(f[1]), "tip": num(f[2]), "max_fee": num(f[3]),
            "gas": num(f[4]), "to": "0x" + f[5].hex(), "value": num(f[6]), "data": f[7]}


def serve_rpc(chain, name):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            m, p = req["method"], req["params"]
            result, error = None, None
            mine = chain.per.get(name, {})
            forget = mine.get("forget", False)  # knows no transfer and no balance for the board
            if m == "eth_chainId":
                result = hex(mine.get("chain_id", chain.chain_id))
            elif m == "eth_blockNumber":
                result = hex(chain.block - chain.lag_blocks)
            elif m == "eth_getBalance":
                who = p[0].lower()
                bal = chain.balances.get(who, 0)
                if who == ADDRESS.lower() and (forget or chain.lag_blocks and chain.stale_balance is not None):
                    bal = 0 if forget else chain.stale_balance
                elif p[1] == "pending" and not forget and not mine.get("no_pending_balance"):
                    bal += sum(t["value"] for h, t in chain.txs.items()
                               if t["to"] == who and h not in chain.receipts)
                result = hex(bal)
            elif m == "eth_call":
                data = p[0]["data"]
                if data.startswith("0xc1c1d218"):
                    word = chain.bond.get(name, BOND)
                elif data.startswith("0x6177fd18"):
                    word = int(chain.staked)
                else:
                    word = chain.stake
                result = "0x" + hex(word)[2:].rjust(64, "0")
            elif m == "eth_estimateGas":
                if mine.get("estimate_error"):
                    error = {"code": -32000, "message": "estimate failed"}
                else:
                    gas = mine.get("estimate", chain.estimate if chain.estimate is not None else (
                        PLAIN_GAS if chain.used(p[0]["to"]) else NEW_ACCOUNT_GAS + 1_000))
                    result = hex(gas)
            elif m == "eth_getTransactionCount":
                who = p[0].lower()
                pending = sum(1 for h, t in chain.txs.items()
                              if t["from"] == who and h not in chain.receipts)
                result = hex(chain.nonces.get(who, 0) + (pending if p[1] == "pending" else 0))
            elif m == "eth_getBlockByNumber":
                result = {"baseFeePerGas": hex(chain.base_fee)}
            elif m == "eth_maxPriorityFeePerGas":
                result = hex(chain.tip)
            elif m == "eth_getTransactionByHash":
                tx = None if forget else chain.txs.get(p[0])
                result = tx and {"gas": hex(tx["gas"])}
            elif m == "eth_getTransactionReceipt":
                result = None if forget else chain.receipts.get(p[0])
            elif m == "eth_sendRawTransaction":
                raw = bytes.fromhex(p[0][2:])
                chain.sent.append(raw)
                if chain.drop_broadcast:
                    error = {"code": -32000, "message": "dropped"}
                else:
                    tx = decode(raw)
                    sender = Account.recover_transaction(raw).lower()
                    h = "0x" + keccak(raw).hex()
                    chain.txs[h] = {"from": sender, "to": tx["to"].lower(), "value": tx["value"],
                                    "gas": tx["gas"]}
                    if chain.auto_mine:
                        chain.mine()
                    if chain.lose_reply:
                        self.close_connection = True
                        return  # no reply at all
                    result = h
            reply = {"jsonrpc": "2.0", "id": req["id"]}
            reply.update({"error": error} if error else {"result": result})
            body = json.dumps(reply).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def check_transfer(raw, value, nonce=None, gas_at_least=NEW_ACCOUNT_GAS):
    tx = decode(raw)
    assert tx["chain_id"] == 11155111, tx
    assert tx["to"].lower() == ADDRESS.lower() and tx["to"].lower() != REGISTRY, tx
    assert tx["value"] == value, (tx["value"], value)
    assert gas_at_least <= tx["gas"] <= MAX_TRANSFER_GAS and tx["data"] == b"", tx
    assert tx["gas"] * tx["max_fee"] <= MAX_TRANSFER_FEE, tx
    assert tx["max_fee"] >= 10_000_000 and 1_000_000 <= tx["tip"] <= 100_000_000, tx
    if nonce is not None:
        assert tx["nonce"] == nonce, tx
    return tx


class FakeBoard(threading.Thread):
    """Answers on the FIFO by appending console lines to the log. `split` writes each status
    line in two pieces with a pause, cutting inside the address; `extra` is appended to it."""

    def __init__(self, tmp, registration="none", consent=False, bench=False, mode="setup",
                 split=False, wallet=ADDRESS, deferred=False, extra="", operator=None,
                 operator_sig=None, bond_tx=0, blocked=None):
        super().__init__(daemon=True)
        self.fifo, self.logfile = os.path.join(tmp, "f"), os.path.join(tmp, "l")
        self.registration, self.consent, self.bench, self.mode = registration, consent, bench, mode
        self.split, self.wallet, self.deferred, self.extra = split, wallet, deferred, extra
        self.operator, self.operator_sig, self.bond_tx, self.blocked = operator, operator_sig, bond_tx, blocked

        self.commands = []
        os.mkfifo(self.fifo)
        open(self.logfile, "w").close()
        self.start()

    def operator_fields(self):
        done = self.registration == "done"
        operator = self.operator or (self.wallet if done else "none")
        sig = self.operator_sig or ("ok" if done else "none")
        return f"operator={operator} operator_sig={sig}"

    def run(self):
        fd = os.open(self.fifo, os.O_RDWR)
        buf = b""
        while True:
            buf += os.read(fd, 256)
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                self.answer(line.decode())

    def write(self, text):
        with open(self.logfile, "a") as f:
            f.write(text)

    def answer(self, line):
        self.commands.append(line)
        words = line.split()
        if words[:1] == ["set"]:
            if words[1] == "bond_ok":
                self.consent = True
            if words[1] == "bench":
                self.bench = True
            self.write(f"CONSOLE ok cmd=set key={words[1]} len=1 applies=next_boot\n")
        elif words[:1] == ["unset"]:
            if words[1] == "bench":
                # As on the board: the change shows in `status` a few seconds later.
                threading.Timer(2.0, lambda: setattr(self, "bench", False)).start()
            self.write(f"CONSOLE ok cmd=unset key={words[1]}\n")
        elif line == "status" and self.mode == "node":
            wallet = self.wallet if self.registration == "done" else "none"
            self.write(f"CONSOLE ok cmd=status mode=node onion=abc.onion wallet={wallet} "
                       f"consent={int(self.consent)} bench={int(self.bench)} deferred={int(self.deferred)} "
                       f"bond_tx={self.bond_tx} {self.operator_fields()}\n")
        elif line == "status":
            wallet = self.wallet if self.consent or self.registration == "done" else "none"
            out = (f"CONSOLE ok cmd=status mode={self.mode} onion=abc.onion wallet={wallet} "
                   f"registration={self.registration} consent={int(self.consent)} bench={int(self.bench)} "
                   f"deferred={int(self.deferred)} bond_fails=0 finished=0 {self.operator_fields()}"
                   + (f" blocked=\"{self.blocked}\"" if self.blocked else "")
                   + f" setup: bond status=funding (\"waiting for funds\"){self.extra}\n")
            if self.split:
                cut = out.index("wallet=") + 12
                self.write(out[:cut])
                time.sleep(1.0)
                self.write(out[cut:])
            else:
                self.write(out)
        else:
            self.write(f"CONSOLE error cmd={words[0]}\n")


def run(tmp, chain, board, *extra, key=KEY, key_mode=0o600, ledger="ledger.tsv", same_rpc=False):
    a, b = serve_rpc(chain, "a"), serve_rpc(chain, "b")
    keyfile = os.path.join(tmp, "key.json")
    with open(keyfile, "w") as f:
        json.dump({"private_key": key}, f)
    os.chmod(keyfile, key_mode)
    url_a = f"http://127.0.0.1:{a.server_port}"
    url_b = url_a if same_rpc else f"http://127.0.0.1:{b.server_port}"
    cmd = [sys.executable, os.path.join(HERE, "prefund.py"), "--fifo", board.fifo, "--log",
           board.logfile, "--label", "t", "--rpc", url_a, "--rpc2", url_b,
           "--ledger", os.path.join(tmp, ledger), "--state-dir", os.path.join(tmp, "state"),
           "--wait", "0", "--poll", "0.3", *[x.replace("KEYFILE", keyfile) for x in extra]]
    done = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    a.shutdown()
    b.shutdown()
    done.out = done.stdout + done.stderr
    assert KEY[2:] not in done.out and KEY2[2:] not in done.out
    return done


FUND = ("--fund", "--key-file", "KEYFILE")


def ledger(tmp, name="ledger.tsv"):
    path = os.path.join(tmp, name)
    return open(path).read() if os.path.exists(path) else ""


def no_secrets_on_disk(tmp):
    for root, _, files in os.walk(tmp):
        for f in files:
            path = os.path.join(root, f)
            if f == "key.json" or stat_is_fifo(path):
                continue
            text = open(path, "rb").read()
            for key in (KEY, KEY2):
                assert key[2:].encode() not in text and key[2:].upper().encode() not in text, path


def stat_is_fifo(path):
    import stat
    return stat.S_ISFIFO(os.stat(path).st_mode)


# ---------------------------------------------------------------------------------------------


def without_fund_prints_marks_sends_nothing_and_fails_loudly(tmp):
    chain, board = Chain(), FakeBoard(tmp)
    r = run(tmp, chain, board)
    assert r.returncode != 0 and "NOT READY TO SHIP" in r.out, r.out
    assert "set bench 1" in board.commands and "set bond_ok 1" in board.commands
    assert f"SEND 0.0025 Sepolia ETH to {ADDRESS}" in r.out, r.out
    assert chain.sent == [] and "printed_address" in ledger(tmp)
    last = r.out.splitlines()[-1]
    assert "board now:" in last and "bench=1" in last and "on the bench" in last, r.out


def a_new_account_transfer_gets_the_gas_it_needs(tmp):
    chain, board = Chain(auto_mine=True), FakeBoard(tmp)
    r = run(tmp, chain, board, *FUND)
    assert len(chain.sent) == 1, r.out
    check_transfer(chain.sent[0], DEFAULT, nonce=7)
    assert chain.balances[ADDRESS.lower()] == DEFAULT, r.out
    assert "funding_sent" in ledger(tmp)
    no_secrets_on_disk(tmp)


def a_transfer_that_runs_out_of_gas_is_reported_and_the_next_run_sends_anew(tmp):
    chain, board = Chain(auto_mine=True, estimate=PLAIN_GAS), FakeBoard(tmp)  # a lying estimate
    r = run(tmp, chain, board, *FUND, "--wait", "5")
    assert r.returncode != 0, r.out
    assert "funding transfer failed on chain: out of gas" in r.out, r.out
    assert "funding_failed:out of gas" in ledger(tmp)
    assert chain.balances[ADDRESS.lower()] == 0
    chain.estimate = None
    r = run(tmp, chain, board, *FUND, "--wait", "5")
    assert len(chain.sent) == 2, r.out
    check_transfer(chain.sent[1], DEFAULT, nonce=8)
    assert "failed on chain" in r.out and chain.balances[ADDRESS.lower()] == DEFAULT, r.out


def only_the_shortfall_is_sent(tmp):
    chain, board = Chain(), FakeBoard(tmp)
    chain.balances[ADDRESS.lower()] = BOND
    run(tmp, chain, board, *FUND)
    assert len(chain.sent) == 1
    check_transfer(chain.sent[0], DEFAULT - BOND, gas_at_least=PLAIN_GAS)


def a_wallet_holding_the_amount_gets_nothing(tmp):
    chain, board = Chain(), FakeBoard(tmp)
    chain.balances[ADDRESS.lower()] = DEFAULT
    r = run(tmp, chain, board, *FUND)
    assert chain.sent == [] and "nothing to send" in r.out, r.out


def a_mined_transfer_is_waited_for_not_repeated(tmp):
    chain, board = Chain(), FakeBoard(tmp)
    run(tmp, chain, board, *FUND)
    chain.mine()
    chain.lag_blocks = 1  # the endpoint has not caught up with the block holding it
    lag = threading.Timer(3.0, lambda: setattr(chain, "lag_blocks", 0))
    lag.start()
    r = run(tmp, chain, board, *FUND)
    assert len(chain.sent) == 1 and "nothing to send" in r.out, r.out


def a_lost_reply_never_sends_twice_whatever_the_ledger_or_funder(tmp):
    chain, board = Chain(lose_reply=True), FakeBoard(tmp)
    run(tmp, chain, board, *FUND)
    assert len(chain.sent) == 1
    chain.lose_reply = False
    r = run(tmp, chain, board, *FUND, ledger="elsewhere.tsv")
    assert len(chain.sent) == 1 and "may still arrive" in r.out, r.out
    r = run(tmp, chain, board, *FUND, key=KEY2)  # another funding wallet: still nothing
    assert len(chain.sent) == 1 and "may still arrive" in r.out, r.out


def a_lost_broadcast_is_signed_again_at_the_same_nonce(tmp):
    chain, board = Chain(drop_broadcast=True), FakeBoard(tmp)
    run(tmp, chain, board, *FUND)
    chain.drop_broadcast = False
    r = run(tmp, chain, board, *FUND)
    assert len(chain.sent) == 2, r.out
    a, b = check_transfer(chain.sent[0], DEFAULT), check_transfer(chain.sent[1], DEFAULT)
    assert a["nonce"] == b["nonce"] == 7


def an_unseen_intent_at_another_nonce_stops_the_run(tmp):
    chain, board = Chain(), FakeBoard(tmp)
    os.makedirs(os.path.join(tmp, "state"))
    with open(os.path.join(tmp, "state", "intents.jsonl"), "w") as f:
        f.write(json.dumps({"from": FUNDER, "to": ADDRESS, "value": DEFAULT, "nonce": 9,
                            "hash": "0x" + "11" * 32}) + "\n")
    r = run(tmp, chain, board, *FUND)
    assert chain.sent == [] and r.returncode != 0, r.out


def a_funder_with_pending_transactions_waits(tmp):
    chain, board = Chain(), FakeBoard(tmp)
    chain.txs["0x" + "22" * 32] = {"from": FUNDER.lower(), "to": "0x" + "33" * 20, "value": 1, "gas": 21000}
    r = run(tmp, chain, board, *FUND)
    assert len(chain.sent) == 0 and "pending" in r.out and r.returncode != 0, r.out


def a_poor_funder_sends_nothing(tmp):
    chain, board = Chain(), FakeBoard(tmp)
    chain.balances[FUNDER.lower()] = DEFAULT
    r = run(tmp, chain, board, *FUND)
    assert chain.sent == [] and "does not hold enough" in r.out and r.returncode != 0, r.out


def fees_are_bounded_and_floored(tmp):
    chain, board = Chain(tip=20_000 * GWEI), FakeBoard(tmp)  # an absurd tip quote is capped
    run(tmp, chain, board, *FUND)
    check_transfer(chain.sent[0], DEFAULT)
    other = os.path.join(tmp, "b")
    os.makedirs(other)
    chain2, board2 = Chain(base_fee=GWEI), FakeBoard(other)  # 1 gwei base: too dear
    r = run(other, chain2, board2, *FUND)
    assert chain2.sent == [] and "fees are high" in r.out, r.out
    third = os.path.join(tmp, "c")
    os.makedirs(third)
    chain3, board3 = Chain(base_fee=0, tip=0), FakeBoard(third)  # zero quotes: the floors
    run(third, chain3, board3, *FUND)
    check_transfer(chain3.sent[0], DEFAULT)


def gas_estimates_are_bounded(tmp):
    chain, board = Chain(estimate=400_000), FakeBoard(tmp)
    r = run(tmp, chain, board, *FUND)
    assert chain.sent == [] and "over the tool's cap" in r.out, r.out


def amounts_are_bounded(tmp):
    chain, board = Chain(), FakeBoard(tmp)
    r = run(tmp, chain, board, *FUND, "--amount", "0.006")
    assert chain.sent == [] and "--allow-amount" in r.out, r.out
    r = run(tmp, chain, board, *FUND, "--amount", "0.006", "--allow-amount", "0.007")
    assert chain.sent == [] and "--allow-amount" in r.out, r.out
    r = run(tmp, chain, board, *FUND, "--amount", "0.02", "--allow-amount", "0.02")
    assert chain.sent == [] and "absolute cap" in r.out, r.out
    r = run(tmp, chain, board, *FUND, "--amount", "0.001")
    assert chain.sent == [] and "less than one bond try" in r.out, r.out
    r = run(tmp, chain, board, *FUND, "--amount", "0.006", "--allow-amount", "0.006")
    assert len(chain.sent) == 1, r.out
    check_transfer(chain.sent[0], 6 * MILLI)


def the_bond_must_be_the_expected_one_on_both_endpoints(tmp):
    chain, board = Chain(bond={"b": 300 * MILLI}), FakeBoard(tmp)
    r = run(tmp, chain, board, *FUND)
    assert chain.sent == [] and board.commands == [] and "not the 0.001" in r.out, r.out


def two_different_endpoints_are_required(tmp):
    chain, board = Chain(), FakeBoard(tmp)
    r = run(tmp, chain, board, *FUND, same_rpc=True)
    assert chain.sent == [] and board.commands == [] and "two different endpoints" in r.out, r.out


def a_loose_key_file_is_refused(tmp):
    chain, board = Chain(), FakeBoard(tmp)
    r = run(tmp, chain, board, *FUND, key_mode=0o644)
    assert r.returncode != 0 and "readable by group" in r.out and board.commands == []


def two_runs_cannot_share_the_funder(tmp):
    chain, board = Chain(), FakeBoard(tmp)
    os.makedirs(os.path.join(tmp, "state"))
    held = open(os.path.join(tmp, "state", f"{FUNDER.lower()}.lock"), "w")
    fcntl.flock(held, fcntl.LOCK_EX)
    r = run(tmp, chain, board, *FUND)
    assert chain.sent == [] and "another prefund run" in r.out and r.returncode != 0, r.out


def a_status_line_in_two_pieces_is_read_whole(tmp):
    chain, board = Chain(staked=True), FakeBoard(tmp, registration="done", split=True)
    r = run(tmp, chain, board, *FUND)
    assert "set bond_ok 1" not in board.commands, board.commands
    assert ADDRESS in ledger(tmp) and chain.sent == [], r.out


def the_first_wallet_field_counts(tmp):
    chain, board = Chain(), FakeBoard(tmp, extra=" why=\"wallet=0x0000000000000000000000000000000000000001\"")
    r = run(tmp, chain, board, *FUND)
    assert len(chain.sent) == 1, r.out
    check_transfer(chain.sent[0], DEFAULT)


def bad_wallets_are_never_used(tmp):
    for wallet in ("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed",  # checksum wrong
                   "0x0000000000000000000000000000000000000000",
                   "0x94ECed0c1C7a8793a5c901C8c1995c8E7039A868"):  # the registry
        sub = os.path.join(tmp, wallet[-4:])
        os.makedirs(sub)
        chain, board = Chain(), FakeBoard(sub, wallet=wallet)
        r = run(sub, chain, board, *FUND)
        assert chain.sent == [] and r.returncode != 0, (wallet, r.out)


def an_exiting_address_is_not_funded(tmp):
    chain, board = Chain(stake=BOND), FakeBoard(tmp)
    r = run(tmp, chain, board, *FUND)
    assert chain.sent == [] and "exiting" in r.out, r.out


def ship_ready_needs_everything_and_clears_the_mark(tmp):
    chain = Chain(staked=True)
    board = FakeBoard(tmp, registration="done", consent=True, bench=True)
    r = run(tmp, chain, board)
    assert "unset bench" in board.commands and "consent" in r.out and r.returncode != 0, r.out
    board.consent = False
    board.deferred = True
    r = run(tmp, chain, board)
    assert "deferred" in r.out and r.returncode != 0, r.out
    board.deferred = False
    r = run(tmp, chain, board)
    assert "ready_to_ship" in ledger(tmp) and r.returncode == 0 and "READY TO SHIP" in r.out, r.out
    board.bench = True
    board.commands.clear()
    r = run(tmp, chain, board)
    assert "unset bench" in board.commands and r.returncode == 0, r.out
    chain.staked = False
    r = run(tmp, chain, board)
    assert "does not say isStaked" in r.out and r.returncode != 0, r.out


def ship_ready_asks_both_endpoints(tmp):
    chain = Chain(staked=True)
    board = FakeBoard(tmp, registration="done")
    # Only the second endpoint says "not staked": the check must still fail.
    original = serve_rpc

    def serve(chain_, name):
        if name == "b":
            c2 = Chain(staked=False)
            c2.bond = chain_.bond
            return original(c2, name)
        return original(chain_, name)
    globals()["serve_rpc"] = serve
    try:
        r = run(tmp, chain, board)
    finally:
        globals()["serve_rpc"] = original
    assert "does not say isStaked" in r.out and r.returncode != 0, r.out


def the_ship_ready_rule_itself(tmp):
    """Each condition on its own, called directly (the run only gets here once registration is
    done and after clearing the mark, so the flow alone cannot show each one matters)."""
    sys.path.insert(0, HERE)
    import prefund

    class Endpoint:
        def __init__(self, staked):
            self.url, self.staked = "fake", staked

        def chain_view(self, _):
            return {"staked": self.staked}
    good = {"registration": "done", "consent": "0", "bench": "0", "deferred": "0",
            "operator": ADDRESS, "operator_sig": "ok"}
    both = [Endpoint(True), Endpoint(True)]
    assert prefund.ship_ready(good, both, ADDRESS) == []
    for key, bad in [("registration", "running"), ("registration", "failed"), ("consent", "1"),
                     ("bench", "1"), ("deferred", "1"),
                     ("operator", "0x" + "11" * 20), ("operator", "none"),
                     ("operator_sig", "bad"), ("operator_sig", "none")]:
        assert prefund.ship_ready({**good, key: bad}, both, ADDRESS), (key, bad)
    assert prefund.ship_ready(good, [Endpoint(True), Endpoint(False)], ADDRESS)
    assert prefund.ship_ready(good, [Endpoint(False), Endpoint(True)], ADDRESS)


def a_bench_mark_that_will_not_clear_is_not_ready(tmp):
    chain = Chain(staked=True)
    board = FakeBoard(tmp, registration="done", bench=True)
    original = board.answer

    def answer(line):
        if line == "unset bench":
            board.commands.append(line)
            board.write("CONSOLE ok cmd=unset key=bench\n")  # says ok, but the mark stays
            return
        original(line)
    board.answer = answer
    r = run(tmp, chain, board)
    assert "bench mark is still set" in r.out and r.returncode != 0, r.out


def a_forgetful_endpoint_never_causes_a_second_transfer(tmp):
    """The first endpoint forgets a mined transfer (balance 0, no record of the hash)."""
    chain, board = Chain(auto_mine=True), FakeBoard(tmp)
    run(tmp, chain, board, *FUND)
    assert len(chain.sent) == 1
    chain.per["a"] = {"forget": True}
    for _ in range(3):
        r = run(tmp, chain, board, *FUND)
    assert len(chain.sent) == 1, r.out


def a_pending_transfer_from_another_state_dir_is_seen_on_chain(tmp):
    """Two key files and two state directories: the chain's pending balance stops the second."""
    chain, board = Chain(), FakeBoard(tmp)
    run(tmp, chain, board, *FUND)
    assert len(chain.sent) == 1
    other = os.path.join(tmp, "elsewhere")
    os.makedirs(other)
    board2 = FakeBoard(other)
    r = run(other, chain, board2, *FUND, key=KEY2)
    assert len(chain.sent) == 1, r.out


def the_larger_estimate_with_its_margin_is_used(tmp):
    chain, board = Chain(auto_mine=True), FakeBoard(tmp)
    chain.per["a"] = {"estimate": 150_000}  # the first endpoint under-estimates
    chain.per["b"] = {"estimate": 207_000}
    run(tmp, chain, board, *FUND)
    assert len(chain.sent) == 1
    tx = check_transfer(chain.sent[0], DEFAULT)
    assert tx["gas"] == int(207_000 * 1.2), tx


def an_estimate_error_on_either_endpoint_sends_nothing(tmp):
    for name in ("a", "b"):
        sub = os.path.join(tmp, name)
        os.makedirs(sub)
        chain, board = Chain(), FakeBoard(sub)
        chain.per[name] = {"estimate_error": True}
        r = run(sub, chain, board, *FUND)
        assert chain.sent == [] and "could not estimate" in r.out, (name, r.out)


def an_unseen_transfer_from_another_funder_blocks(tmp):
    chain, board = Chain(drop_broadcast=True), FakeBoard(tmp)
    run(tmp, chain, board, *FUND)  # recorded, never landed
    chain.drop_broadcast = False
    r = run(tmp, chain, board, *FUND, key=KEY2)
    assert len(chain.sent) == 1 and r.returncode != 0, r.out


def fund_itself_refuses_a_pending_transfer(tmp):
    """`fund()` checks again under its lock (the run's own check is earlier, without it)."""
    sys.path.insert(0, HERE)
    import prefund
    chain = Chain()
    a, b = serve_rpc(chain, "a"), serve_rpc(chain, "b")
    keyfile = os.path.join(tmp, "key.json")
    with open(keyfile, "w") as f:
        json.dump({"private_key": KEY}, f)
    os.chmod(keyfile, 0o600)
    state = os.path.join(tmp, "state")
    os.makedirs(state)
    pending = "0x" + "44" * 32
    chain.txs[pending] = {"from": FUNDER.lower(), "to": ADDRESS.lower(), "value": DEFAULT, "gas": 250000}
    prefund.record_intent(state, {"from": FUNDER, "to": ADDRESS, "value": DEFAULT, "nonce": 7,
                                  "hash": pending})
    rpcs = [prefund.Rpc(f"http://127.0.0.1:{a.server_port}"),
            prefund.Rpc(f"http://127.0.0.1:{b.server_port}")]
    got = prefund.fund(rpcs, keyfile, ADDRESS, DEFAULT, "t", state)
    a.shutdown()
    b.shutdown()
    assert got == pending and len(chain.sent) == 0


def fund_itself_refuses_an_unseen_transfer_from_another_funder(tmp):
    sys.path.insert(0, HERE)
    import prefund
    chain = Chain()
    a, b = serve_rpc(chain, "a"), serve_rpc(chain, "b")
    keyfile = os.path.join(tmp, "key.json")
    with open(keyfile, "w") as f:
        json.dump({"private_key": KEY}, f)
    os.chmod(keyfile, 0o600)
    state = os.path.join(tmp, "state")
    os.makedirs(state)
    # Never seen, FUNDER2's nonce 7 unused, and the same number as FUNDER's next nonce: only
    # the other-funder rule stops a second transfer here.
    prefund.record_intent(state, {"from": FUNDER2, "to": ADDRESS, "value": DEFAULT, "nonce": 7,
                                  "hash": "0x" + "55" * 32})
    rpcs = [prefund.Rpc(f"http://127.0.0.1:{a.server_port}"),
            prefund.Rpc(f"http://127.0.0.1:{b.server_port}")]
    try:
        prefund.fund(rpcs, keyfile, ADDRESS, DEFAULT, "t", state)
        refused = False
    except prefund.Stop:
        refused = True
    a.shutdown()
    b.shutdown()
    assert refused and chain.sent == []


def the_larger_balance_counts_without_any_record(tmp):
    """No recorded transfer here (another bench machine sent it): only the balance protects,
    and the first endpoint has forgotten it."""
    chain, board = Chain(), FakeBoard(tmp)
    chain.balances[ADDRESS.lower()] = DEFAULT
    chain.per["a"] = {"forget": True}
    r = run(tmp, chain, board, *FUND)
    assert chain.sent == [] and "nothing to send" in r.out, r.out


def both_endpoints_are_asked_about_each_recorded_transfer(tmp):
    """The first endpoint has forgotten a pending transfer the second still sees, and no
    endpoint counts it in a pending balance: only asking both about the hash protects."""
    chain, board = Chain(), FakeBoard(tmp)
    run(tmp, chain, board, *FUND)
    assert len(chain.sent) == 1
    chain.per["a"] = {"forget": True, "no_pending_balance": True}
    chain.per["b"] = {"no_pending_balance": True}
    r = run(tmp, chain, board, *FUND)
    assert len(chain.sent) == 1 and "disagree" in r.out, r.out


def a_stale_balance_is_not_trusted_before_the_block(tmp):
    chain, board = Chain(), FakeBoard(tmp)
    run(tmp, chain, board, *FUND)
    chain.mine()
    chain.lag_blocks, chain.stale_balance = 1, 0  # reads 0 until it has the block
    threading.Timer(3.0, lambda: setattr(chain, "lag_blocks", 0)).start()
    r = run(tmp, chain, board, *FUND)
    assert len(chain.sent) == 1, r.out


def an_unquoted_second_wallet_field_does_not_win(tmp):
    chain, board = Chain(), FakeBoard(tmp, extra=" wallet=0x0000000000000000000000000000000000000001")
    run(tmp, chain, board, *FUND)
    assert len(chain.sent) == 1
    check_transfer(chain.sent[0], DEFAULT)


def the_node_check_needs_operator_signature_and_no_bond_record(tmp):
    chain = Chain(staked=True)
    for name, kw in [("op", {"operator": "0x" + "11" * 20}), ("sig", {"operator_sig": "bad"}),
                     ("tx", {"bond_tx": 1})]:
        sub = os.path.join(tmp, name)
        os.makedirs(sub)
        board = FakeBoard(sub, mode="node", registration="done", **kw)
        r = run(sub, chain, board)
        assert r.returncode != 0 and "result: ready_to_ship" not in r.out, (name, r.out)


def the_chain_id_is_checked_on_both_endpoints(tmp):
    chain, board = Chain(), FakeBoard(tmp)
    chain.per["b"] = {"chain_id": 1}
    r = run(tmp, chain, board, *FUND)
    assert r.returncode != 0 and "not Sepolia" in r.out and chain.sent == [] and board.commands == []


def a_board_that_defers_after_the_mark_gets_nothing(tmp):
    chain, board = Chain(), FakeBoard(tmp)
    original = board.answer

    def answer(line):
        original(line)
        if line == "set bench 1":
            board.deferred = True  # as a board past its old 12-hour bound did
    board.answer = answer
    r = run(tmp, chain, board, *FUND)
    assert chain.sent == [] and "deferring" in r.out and r.returncode != 0, r.out


def a_blocked_board_stops_the_run_with_its_reason(tmp):
    chain, board = Chain(auto_mine=True), FakeBoard(tmp, blocked="the bond needs more gas than the board allows")
    r = run(tmp, chain, board, *FUND, "--wait", "30")
    assert r.returncode != 0 and "more gas than the board allows" in r.out, r.out


def a_sent_transfer_is_not_called_nothing_sent(tmp):
    chain, board = Chain(), FakeBoard(tmp)
    r = run(tmp, chain, board, *FUND)
    assert len(chain.sent) == 1 and "nothing was sent" not in r.out and "was sent" in r.out, r.out


def an_unexpected_error_still_ends_with_the_board_state(tmp):
    chain, board = Chain(), FakeBoard(tmp)
    keyfile_bad = os.path.join(tmp, "bad.json")
    with open(keyfile_bad, "w") as f:
        f.write("{not json")
    os.chmod(keyfile_bad, 0o600)
    r = run(tmp, chain, board, "--fund", "--key-file", keyfile_bad)
    assert r.returncode != 0 and "Traceback" not in r.out and "NOT READY TO SHIP" in r.out, r.out


def endpoints_are_told_apart_by_host(tmp):
    chain, board = Chain(), FakeBoard(tmp)
    r = run(tmp, chain, board, *FUND, same_rpc=True)
    assert "different hosts" in r.out and chain.sent == []


def other_chains_are_refused(tmp):
    chain, board = Chain(chain_id=1), FakeBoard(tmp)
    r = run(tmp, chain, board, *FUND)
    assert r.returncode != 0 and "not Sepolia" in r.out
    assert chain.sent == [] and board.commands == []


def an_unregistered_node_is_not_touched(tmp):
    chain, board = Chain(), FakeBoard(tmp, mode="node")
    r = run(tmp, chain, board, *FUND)
    assert r.returncode != 0 and "not registered" in r.out, r.out
    assert chain.sent == [] and set(board.commands) == {"status"}, board.commands


def a_registered_node_is_verified_without_changes(tmp):
    """The state the Heltec was in after its registration: a node, registered on chain."""
    chain = Chain(staked=True)
    board = FakeBoard(tmp, mode="node", registration="done")
    r = run(tmp, chain, board, *FUND)
    assert r.returncode == 0 and "READY TO SHIP" in r.out, r.out
    assert set(board.commands) == {"status"} and chain.sent == [], board.commands
    assert "ready_to_ship" in ledger(tmp)
    board.consent = True  # a leftover consent: not ready, and still nothing changed
    r = run(tmp, chain, board, *FUND)
    assert r.returncode != 0 and "consent" in r.out and "set" not in " ".join(board.commands)


def the_verdict_waits_for_the_unset_to_show(tmp):
    """Seen on the board: `status` right after `unset bench` still said bench=1. The fake board
    shows the change 2 s late; the run must still end ready."""
    chain = Chain(staked=True)
    board = FakeBoard(tmp, registration="done", bench=True)
    r = run(tmp, chain, board)
    assert r.returncode == 0 and "READY TO SHIP" in r.out, r.out
    assert "set bond_ok 1" not in board.commands and chain.sent == []


if __name__ == "__main__":
    failed = 0
    skip = {"serve_rpc", "decode", "ledger", "check_transfer", "no_secrets_on_disk", "stat_is_fifo"}
    for name, fn in list(globals().items()):
        if callable(fn) and getattr(fn, "__module__", "") == "__main__" and name[0].islower() \
                and name not in skip and getattr(fn, "__code__", None) and fn.__code__.co_argcount == 1:
            with tempfile.TemporaryDirectory() as tmp:
                try:
                    fn(tmp)
                    print(f"ok {name}")
                except Exception as e:  # an unexpected exception is a failure too
                    failed += 1
                    print(f"FAIL {name}: {type(e).__name__}: {str(e)[:800]}")
    sys.exit(1 if failed else 0)
