#!/usr/bin/env python3
"""Two veasna-cli processes on this machine find each other by LAN beacon and chat.

Run: cargo build -p veasna-cli && python3 scripts/cli-chat-test.py [path/to/veasna-cli]
"""
import os, queue, subprocess, sys, tempfile, threading, time

BIN = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.environ.get("CARGO_TARGET_DIR", "target"), "debug", "veasna-cli")
TMP = tempfile.mkdtemp(prefix="veasna-cli-test-")


def cli(*args):
    subprocess.run([BIN, "--data", *args], check=True, capture_output=True, text=True)


def start(d):
    p = subprocess.Popen([BIN, "--data", os.path.join(TMP, d), "run", "--own-relays-only"], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    q = queue.Queue()
    threading.Thread(target=lambda: [q.put(l.rstrip()) for l in p.stdout], daemon=True).start()
    return p, q


def say(p, s):
    p.stdin.write(s + "\n")
    p.stdin.flush()


def wait(q, pred, tag, t=40):
    end = time.time() + t
    while time.time() < end:
        try:
            line = q.get(timeout=0.5)
        except queue.Empty:
            continue
        print(tag, line)
        if pred(line):
            return line
    sys.exit(f"FAIL: timed out ({tag})")


cli(os.path.join(TMP, "a"), "init", "--name", "Alice")
cli(os.path.join(TMP, "b"), "init", "--name", "Bob")
a, aq = start("a")
b, bq = start("b")
wait(aq, lambda l: l.startswith("online"), "A")
wait(bq, lambda l: l.startswith("online"), "B")
say(b, "link")
link = wait(bq, lambda l: l.startswith("veasna://"), "B")
say(a, "add " + link + " hi")
wait(bq, lambda l: "contact request from Alice" in l, "B")
say(b, "accept 1")
wait(aq, lambda l: "accepted your request" in l, "A")
say(a, "send 1 Hello Bob")
wait(bq, lambda l: "Hello Bob" in l, "B")
say(b, "send 1 Hi Alice")
wait(aq, lambda l: "Hi Alice" in l, "A")
for p in (a, b):
    say(p, "quit")
print("OK")
