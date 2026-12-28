#!/usr/bin/env python3
"""
Tests for the delivery mode "forward", with a fake server to forward mails to,
and for TLS (these need the command openssl, to make certificates).

    test/forward.py [--slow] [path to barid] [names of tests]

They run at the same time, each with a barid of its own, and take about half a
minute because of FORWARD_TIMEOUT. The ones that need more than that, such as
waiting for FORWARD_TIMEOUT_MAIL, only run with --slow.
"""
import concurrent.futures
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

ARGS = [a for a in sys.argv[1:] if a != "--slow"]
SLOW = "--slow" in sys.argv
BARID = os.path.abspath(ARGS[0] if ARGS else "barid")
STEPS = ["PROXY", "EHLO", "MAIL", "RCPT", "DATA", "."]
MAIL = b"Subject: hi\r\n\r\nhello\r\n"
RSA = ["rsa:2048"]
P256 = ["ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"]
P384 = ["ec", "-pkeyopt", "ec_paramgen_curve:secp384r1"]
TESTS = {}


def test(fn):
    TESTS[fn.__name__] = fn


def slow_test(fn):
    if SLOW:
        test(fn)


class Upstream:
    """The other server. It answers each step with replies[step], which is bytes,
    a function that makes them from the line, b"" (hang up) or None (silence)."""

    def __init__(self, **replies):
        self.replies = {"PROXY": b"220 up.example ESMTP\r\n",
                        "EHLO": b"250-up.example hello\r\n250-SIZE 1000\r\n250 8BITMIME\r\n",
                        "MAIL": b"250 2.1.0 OK\r\n", "RCPT": b"250 2.1.5 OK\r\n",
                        "DATA": b"354 go ahead\r\n", ".": b"250 2.0.0 queued as 1\r\n"}
        self.replies.update(replies)
        self.conns = []
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            conn = {"lines": [], "mail": None, "closed": threading.Event()}
            sock = self.sock.accept()[0]
            self.conns.append(conn)
            threading.Thread(target=self.serve, args=(sock, conn), daemon=True).start()

    def serve(self, sock, conn):
        try:
            self.session(sock, conn)
        except OSError:
            pass
        sock.close()
        conn["closed"].set()

    def session(self, sock, conn):
        buf = b""
        mail = None
        while True:
            while b"\r\n" not in buf:
                more = sock.recv(65536)
                if not more:
                    return
                buf += more
            line, buf = buf.split(b"\r\n", 1)
            if mail is not None and line != b".":
                mail.append(line + b"\r\n")
                continue
            conn["lines"].append(line)
            if mail is not None:
                step, conn["mail"], mail = ".", b"".join(mail), None
            else:
                step = line.split(b" ")[0].decode("latin1")
            reply = self.replies.get(step)
            if callable(reply):
                reply = reply(line)
            if reply is None and step != "QUIT":
                time.sleep(1000)
            if not reply:
                return
            sock.sendall(reply)
            if step == "DATA" and reply[:3] == b"354":
                mail = []


def reserve_port():
    """a port where nothing listens yet, and that nobody else gets while this socket is open"""
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    return sock


class Barid:
    def __init__(self, forward_to=None, mode="mode = forward", conf="", stores=(), tls=None):
        self.stores = stores
        self.tmp = tempfile.TemporaryDirectory(prefix="barid-")
        self.dir = self.tmp.name
        self.reserved = reserve_port()
        self.port = self.reserved.getsockname()[1]
        with open(self.dir + "/barid.ini", "w") as f:
            f.write("[general]\ndomains = example.com\n[network]\nbind = 127.0.0.1\nport = %d\n"
                    "[delivery]\nenable_spf = false\n%s\n" % (self.port, mode))
            if forward_to:
                f.write("[forward]\nhost = 127.0.0.1\nport = %d\n" % forward_to)
            f.write(conf)
            if tls:
                f.write("[ssl]\ncert = tls.crt\nkey = tls.key\n")
                subprocess.run(["openssl", "req", "-x509", "-nodes", "-subj", "/CN=mx.example.com", "-out", "tls.crt",
                                "-keyout", "tls.key", "-newkey"] + tls, cwd=self.dir, check=True, capture_output=True)
        with open(self.dir + "/log", "w") as log:
            self.proc = subprocess.Popen([BARID, "barid.ini"], cwd=self.dir, stderr=log)

    def output(self):
        with open(self.dir + "/log") as log:
            return log.read()

    def __enter__(self):
        while True:
            try:
                socket.create_connection(("127.0.0.1", self.port)).close()
                return self
            except ConnectionError:
                assert self.proc.poll() is None, "barid didn't start: " + self.output()
                time.sleep(0.05)

    def __exit__(self, kind, *exc):
        stopped = self.proc.poll()
        self.proc.kill()
        self.proc.wait()
        files = set(os.listdir(self.dir)) - {"barid.ini", "log", "tls.crt", "tls.key"}
        output = self.output()
        self.tmp.cleanup()
        self.reserved.close()
        if kind is None:
            assert stopped is None, "barid stopped: " + output
            assert "Sanitizer" not in output and "runtime error" not in output, output
            assert files == set(self.stores), "files stored: %s" % files


class Client:
    def __init__(self, barid, hello=b"EHLO client.example"):
        self.sock = socket.create_connection(("127.0.0.1", barid.port), timeout=400)
        self.file = self.sock.makefile("rb")
        assert self.reply()[:4] == b"220 "
        self.hello = self.cmd(hello)

    def reply(self):
        text = b""
        while text[-1:] != b"\n" or line[3:4] == b"-":
            line = self.file.readline()
            assert line, "barid hung up"
            text += line
        return text

    def cmd(self, line):
        self.sock.sendall(line + b"\r\n")
        return self.reply()

    def starttls(self, ciphers="DEFAULT", curve=None):
        """curve, if given, is the only one to offer for the key exchange"""
        eq(self.cmd(b"STARTTLS")[:4], b"220 ")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_ciphers(ciphers)
        if curve:
            ctx.set_ecdh_curve(curve)
        self.file.close()
        self.sock = ctx.wrap_socket(self.sock)
        self.file = self.sock.makefile("rb")
        self.hello = self.cmd(b"EHLO client.example")

    def mail(self, mail=MAIL, sender=b"<a@b.example>", rcpts=(b"<c@example.com>",)):
        """returns the reply to each recipient, and to the mail"""
        eq(self.cmd(b"MAIL FROM:" + sender), b"250 OK\r\n")
        replies = [self.cmd(b"RCPT TO:" + r) for r in rcpts]
        if self.cmd(b"DATA")[:3] == b"354":
            self.sock.sendall(mail)
            replies.append(self.cmd(b"."))
        return replies

    def close(self):
        self.file.close()
        self.sock.close()


def eq(got, want):
    assert got == want, "got %r instead of %r" % (got, want)


def wait_for(b, text):
    start = time.time()
    while text not in b.output():
        assert time.time() - start < 10, "%r isn't in the log: %s" % (text, b.output())
        time.sleep(0.05)


TRY_AGAIN = b"451 TRY AGAIN LATER\r\n"
RCPT_OK = b"250 2.1.5 OK\r\n"
MAIL_OK = b"250 2.0.0 queued as 1\r\n"


@test
def passes_everything_on():
    mail = (b"From: x\r\nSubject: \xff\x80 caf\xc3\xa9\t \r\n\r\nFrom here on\r\n>From there\r\n..\r\n"
            b"...two dots\r\n..one dot \r\n\r\n" + b"x" * 4000 + b"\r\n\r\n\r\n")
    up = Upstream()
    with Barid(up.port) as b:
        c = Client(b)
        eq(c.mail(mail), [RCPT_OK, MAIL_OK])
        conn, = up.conns
        assert conn["closed"].wait(5)
        eq(conn["lines"], [b"PROXY TCP4 127.0.0.1 127.0.0.1 %d 25" % c.sock.getsockname()[1],
                           b"EHLO client.example", b"MAIL FROM:<a@b.example>", b"RCPT TO:<c@example.com>",
                           b"DATA", b".", b"QUIT"])
        eq(conn["mail"], mail)
        # the end of an empty mail has to follow an empty line, or a server may not see it
        eq(c.mail(b""), [RCPT_OK, MAIL_OK])
        eq(up.conns[1]["mail"], b"\r\n")


@test
def relays_the_answer_for_each_recipient():
    answers = {b"no": b"550-5.1.2 Not here\r\n550 5.1.2 at all\r\n", b"later": b"452 4.2.2 Full\r\n",
               b"moved": b"251 2.1.5 Moved\r\n"}
    up = Upstream(RCPT=lambda line: answers.get(line[9:].split(b"@")[0], RCPT_OK))
    with Barid(up.port) as b:
        c = Client(b)
        eq(c.mail(rcpts=[b"<no@example.com>"]), [answers[b"no"]])
        eq(c.cmd(b"RSET"), b"250 OK\r\n")
        eq(c.mail(rcpts=[b"<no@example.com>", b"<c@EXAMPLE.com>", b"<c@example.org>", b"<moved@example.com>",
                         b"<later@example.com>"]),
           [answers[b"no"], RCPT_OK, b"550 USER NOT LOCAL\r\n", answers[b"moved"], answers[b"later"], MAIL_OK])
        eq(up.conns[1]["lines"][3:7], [b"RCPT TO:<no@example.com>", b"RCPT TO:<c@EXAMPLE.com>",
                                       b"RCPT TO:<moved@example.com>", b"RCPT TO:<later@example.com>"])


@test
def checks_domains_first():
    up = Upstream()
    with Barid(up.port) as b:
        eq(Client(b).mail(rcpts=[b"<c@example.org>", b"<c@sub.example.com>"]), [b"550 USER NOT LOCAL\r\n"] * 2)
        eq(up.conns, [])


@test
def leaves_names_to_the_other_server():
    names = [b"<%s@example.com>" % n for n in (b"o'neil+x=y/z", b'"john doe"', b"../../etc/passwd",
                                               b"alice.lock", b"caf\xc3\xa9", b"x" * 300, b"c", b"c")]
    up = Upstream()
    with Barid(up.port, conf="[general]\naccounts = alice bob\n") as b:
        eq(Client(b).mail(rcpts=names), [RCPT_OK] * len(names) + [MAIL_OK])
        eq(up.conns[0]["lines"][3:3 + len(names)], [b"RCPT TO:" + n for n in names])
        assert "ignoring the setting accounts" in b.output()


@test
def null_sender_and_8bitmime():
    up = Upstream()
    with Barid(up.port) as b:
        c = Client(b)
        eq(c.hello, b"250-barid mail server\r\n250-8BITMIME\r\n250 RSET\r\n")
        for sender, passed_on in ((b"<>", b"<>"), (b"<> BODY=8BITMIME", b"<> BODY=8BITMIME"),
                                  (b"<a@b.example> body=8bitMIME", b"<a@b.example> BODY=8BITMIME"),
                                  (b"<a@b.example> BODY=7bit", b"<a@b.example>"), (b" <a@b.example>", b"<a@b.example>")):
            eq(c.mail(sender=sender), [RCPT_OK, MAIL_OK])
            eq(up.conns[-1]["lines"][2], b"MAIL FROM:" + passed_on)


@test
def refuses_bare_cr_and_lf():
    up = Upstream()
    with Barid(up.port) as b:
        c = Client(b)
        for bad in (b"a\nb", b"a\rb", b"a\r", b"\n", b"\r", b"a\r\n.\n", b"a\r\n.\r\r\nMAIL FROM:<x@y.example>",
                    b"\n.\r\nMAIL FROM:<x@y.example>"):
            eq(c.mail(b"Subject: x\r\n\r\n" + bad + b"\r\n"), [RCPT_OK, b"554 BAD MAIL DATA!\r\n"])
            assert up.conns[-1]["closed"].wait(5)
            eq(len(up.conns[-1]["lines"]), 4)
        eq(c.mail(), [RCPT_OK, MAIL_OK])


@test
def refuses_long_commands():
    up = Upstream()
    with Barid(up.port) as b:
        eq(Client(b, b"EHLO " + b"x" * 600).hello, b"500 LINE TOO LONG!\r\n")
        c = Client(b, b"EHLO " + b"x" * 255)
        long = b"x" * 485
        eq(c.mail(sender=b"<%s@b.example>" % long, rcpts=[b"<%s@example.com>" % long]), [RCPT_OK, MAIL_OK])
        eq(c.cmd(b"MAIL FROM:<%s@b.example>" % (long + long)), b"500 LINE TOO LONG!\r\n")
        eq(c.cmd(b"MAIL FROM:<a@b.example>"), b"250 OK\r\n")
        eq(c.cmd(b"RCPT TO:<%s@example.com>" % (long + long)), b"500 LINE TOO LONG!\r\n")
        eq(len(up.conns), 1)


@test
def big_mails_and_long_lines():
    line = b"x" * 998 + b"\r\n"
    biggest = line * (36 * 2 ** 20 // 1000)
    biggest += b"x" * (36 * 2 ** 20 - len(biggest) - 2) + b"\r\n"
    longest = b"x" * 65533 + b"\r\n"
    up = Upstream()
    with Barid(up.port) as b:
        c = Client(b)
        for mail in biggest, line + longest * 3 + line:
            eq(c.mail(mail), [RCPT_OK, MAIL_OK])
            assert up.conns[-1]["mail"] == mail
        eq(c.mail(b"x" + biggest), [RCPT_OK, b"552 TOO MUCH DATA!\r\n"])
        eq(c.mail(line + b"x" + longest + line), [RCPT_OK, b"500 LINE TOO LONG!\r\n"])
        eq(c.mail(), [RCPT_OK, MAIL_OK])


@test
def refuses_addresses_with_two_meanings():
    up = Upstream()
    with Barid(up.port) as b:
        c = Client(b)
        for bad in (b"<a@evil.example> X=<a@b.example>", b"<a@b.example> SIZE=1", b"<a@b.example> BODY=BINARYMIME",
                    b"<@evil.example:a@b.example>", b"<@b.example:>", b"<a@b@c.example>", b"<<a@b.example>>",
                    b"< >", b"<a>", b"<>>",
                    b"<a@b.example>\rDATA", b"<a@b.example>\nDATA", b"a@b.example", b"<a@b.example> BODY=8BITMIME X"):
            eq(c.cmd(b"MAIL FROM:" + bad)[:2], b"50")
        eq(c.cmd(b"MAIL FROM:<a@b.example>"), b"250 OK\r\n")
        for bad in (b"<c@evil.example> X=<c@example.com>", b"<c@example.com> NOTIFY=NEVER", b"<c@example.com",
                    b"<@evil.example:c@example.com>", b"<c@evil.example@example.com>", b"<<c@example.com>",
                    b"<c@example.com>\nDATA", b"<c\r@example.com>", b"<@example.com>", b"<>"):
            eq(c.cmd(b"RCPT TO:" + bad)[:2], b"50")
        eq(up.conns, [])


@test
def nothing_there():
    up = Upstream()
    up.sock = reserve_port()
    port = up.sock.getsockname()[1]
    with Barid(port) as b:
        c = Client(b)
        eq(c.mail(rcpts=[b"<c@example.com>", b"<d@example.com>"]), [TRY_AGAIN] * 2)
        assert "Can't forward mail to 127.0.0.1 port %d: Connection refused" % port in b.output()
        # the same client can go on once the server is up
        up.sock.listen()
        threading.Thread(target=up.accept, daemon=True).start()
        eq(c.cmd(b"RSET"), b"250 OK\r\n")
        eq(c.mail(), [RCPT_OK, MAIL_OK])


def fails_at(step, reply):
    """what a mail gets if that is the answer to a step, and that the next one is fine"""
    up = Upstream(**{step: reply})
    normal = Upstream().replies[step]
    with Barid(up.port) as b:
        c = Client(b)
        replies = c.mail()
        up.replies[step] = normal
        eq(c.cmd(b"RSET"), b"250 OK\r\n")
        eq(c.mail(), [RCPT_OK, MAIL_OK])
        eq(len(up.conns), 2)
    return replies


@test
def hangs_up():
    for step in STEPS:
        eq(fails_at(step, b""), [RCPT_OK, TRY_AGAIN] if step in ("DATA", ".") else [TRY_AGAIN])


@test
def makes_no_sense():
    for step in STEPS:
        for reply in (b"hello\r\n", b"\r\n", b"25 OK\r\n", b"2500 OK\r\n", b"250_OK\r\n", b"250-OK\r\n251 OK\r\n",
                      b"250 OK\r\n250 OK\r\n", b"250 O\0K\r\n", b"250 O\nK\r\n", b"250 O\rK\r\n", b"199 OK\r\n",
                      b"650 OK\r\n", b"250 " + b"x" * 5000 + b"\r\n", b"250-x\r\n" * 1000 + b"250 x\r\n",
                      b"421 4.3.2 Going away\r\n", b"250 x\r\n" if step == "DATA" else b"354 x\r\n"):
            eq(fails_at(step, reply), [RCPT_OK, TRY_AGAIN] if step in ("DATA", ".") else [TRY_AGAIN])


@test
def refuses():
    for step in STEPS:
        for reply in (b"550 5.7.1 No\r\n", b"450-4.7.1 Not\r\n450 4.7.1 now\r\n"):
            eq(fails_at(step, reply), [RCPT_OK, reply] if step in ("DATA", ".") else [reply])


@test
def is_not_set_up_for_barid():
    """those aren't about the mail, so nobody may give up on it"""
    # the answer to the PROXY line, which arrives after the greeting
    eq(fails_at("EHLO", b"500 5.5.1 Unknown command\r\n"), [TRY_AGAIN])
    # it wants a login first
    eq(fails_at("MAIL", b"503 5.5.1 Authentication required\r\n"), [TRY_AGAIN])
    # but this is about the name or the address, or about the mail
    for step in ("EHLO", "MAIL"):
        eq(fails_at(step, b"501 5.5.2 Syntax error\r\n"), [b"501 5.5.2 Syntax error\r\n"])
    eq(fails_at(".", b"503 5.5.3 Message rejected.\r\n"), [RCPT_OK, b"503 5.5.3 Message rejected.\r\n"])


@test
def says_nothing():
    steps = STEPS if SLOW else STEPS[:-1]
    with concurrent.futures.ThreadPoolExecutor() as pool:
        start = time.time()
        for step, replies in zip(steps, pool.map(lambda step: fails_at(step, None), steps)):
            eq(replies, [RCPT_OK, TRY_AGAIN] if step in ("DATA", ".") else [TRY_AGAIN])
        assert time.time() - start < (320 if SLOW else 45)


@slow_test
def stops_reading():
    up = Upstream()
    session = up.session

    def stuck(sock, conn):
        up.replies["DATA"] = lambda line: sock.sendall(b"354 go ahead\r\n") or time.sleep(1000)
        session(sock, conn)
    up.session = stuck
    with Barid(up.port) as b:
        eq(Client(b).mail((b"x" * 1000 + b"\r\n") * 15000), [RCPT_OK, TRY_AGAIN])


@test
def lost_after_a_recipient_was_accepted():
    """the server has forgotten that recipient, so the client must not get a 250"""
    up = Upstream(RCPT=lambda line: RCPT_OK if b"<c@" in line else b"")
    with Barid(up.port) as b:
        c = Client(b)
        eq(c.mail(rcpts=[b"<c@example.com>", b"<d@example.com>", b"<c@example.com>"]),
           [RCPT_OK, TRY_AGAIN, TRY_AGAIN, TRY_AGAIN])
        eq(len(up.conns), 1)
        eq(c.mail(), [RCPT_OK, MAIL_OK])


@test
def pipelining():
    up = Upstream(RCPT=lambda line: b"250 %s\r\n" % line)
    with Barid(up.port) as b:
        c = Client(b)
        one = (b"MAIL FROM:<a@b.example>\r\nRCPT TO:<c@example.com>\r\nRCPT TO:<c@example.org>\r\n"
               b"RCPT TO:<d@example.com>\r\nDATA\r\n" + MAIL + b".\r\n")
        c.sock.sendall(one + b"NOOP\r\n" + one + b"QUIT\r\n")
        want = [b"250 OK", b"250 RCPT TO:<c@example.com>", b"550 USER NOT LOCAL", b"250 RCPT TO:<d@example.com>",
                b"354 SEND DATA PLZ!", MAIL_OK[:-2]]
        eq(c.file.read().split(b"\r\n"), want + [b"250 OK"] + want + [b"221 BYE", b""])
        eq([conn["mail"] for conn in up.conns], [MAIL, MAIL])


@test
def hangs_up_when_the_client_gives_up():
    up = Upstream()
    with Barid(up.port) as b:
        for give_up in (lambda c: c.cmd(b"RSET"), lambda c: c.cmd(b"QUIT"), Client.close):
            c = Client(b)
            c.cmd(b"MAIL FROM:<a@b.example>")
            eq(c.cmd(b"RCPT TO:<c@example.com>"), RCPT_OK)
            assert not up.conns[-1]["closed"].wait(0.1)
            give_up(c)
            assert up.conns[-1]["closed"].wait(5)
            eq(len(up.conns[-1]["lines"]), 4)


@test
def many_at_once():
    up = Upstream(RCPT=lambda line: time.sleep(0.01) or RCPT_OK)
    with Barid(up.port, conf="[network]\nmax_connections = 0\nmax_connections_per_ip = 0\n"
                             "[workers]\ndelivery = 50\n") as b:
        def one(n):
            c = Client(b, b"EHLO client%d.example" % n)
            for i in range(5):
                eq(c.mail(b"I am %d\r\n" % n * 1000, b"<a%d@b.example>" % n, [b"<%d@example.com>" % n] * 3),
                   [RCPT_OK] * 3 + [MAIL_OK])
            return c.sock.getsockname()[1]
        with concurrent.futures.ThreadPoolExecutor(50) as pool:
            ports = list(pool.map(one, range(50)))
        eq(len(up.conns), 250)
        for conn in up.conns:
            n = int(conn["mail"].split()[2])
            eq(conn["mail"], b"I am %d\r\n" % n * 1000)
            eq(conn["lines"][0].split()[4], b"%d" % ports[n])
            eq(conn["lines"][1:4], [b"EHLO client%d.example" % n, b"MAIL FROM:<a%d@b.example>" % n,
                                    b"RCPT TO:<%d@example.com>" % n])


@test
def nobody_waits_for_anyone_else():
    # the server only answers when all clients that there can be are waiting for it
    everyone = threading.Barrier(10)

    def reply(line):
        everyone.wait(20)
        return RCPT_OK

    with Barid(Upstream(RCPT=reply).port, conf="[network]\nmax_connections_per_ip = 0\n") as b:
        time.sleep(0.5)     # barid has to notice first that the connection from __enter__() is gone
        clients = [Client(b) for _ in range(10)]
        with concurrent.futures.ThreadPoolExecutor(10) as pool:
            for replies in pool.map(Client.mail, clients):
                eq(replies, [RCPT_OK, MAIL_OK])


@test
def idle_clients_make_room():
    with Barid(mode="", conf="[network]\nmax_connections = 2\n") as b:
        time.sleep(0.5)     # barid has to notice first that the connection from __enter__() is gone
        idle, active = Client(b), Client(b)
        start = time.time()
        while True:
            eq(active.cmd(b"NOOP")[:4], b"250 ")
            with socket.create_connection(("127.0.0.1", b.port)) as sock:
                if sock.recv(4) != b"421 ":
                    break
            assert time.time() - start < 20, "there is still no room"
            time.sleep(0.5)
        assert time.time() - start > 9, "there was room too early"
        eq(idle.sock.recv(1), b"")
        eq(active.cmd(b"NOOP")[:4], b"250 ")


@test
def starts_tls():
    mail = b"".join(b"%d " % i * 50 + b"\r\n" for i in range(5000))
    for key in RSA, P384:
        up = Upstream()
        with Barid(up.port, tls=key) as b:
            c = Client(b)
            eq(c.hello, b"250-barid mail server\r\n250-8BITMIME\r\n250-STARTTLS\r\n250 RSET\r\n")
            c.starttls()
            eq(c.hello, b"250-barid mail server\r\n250-8BITMIME\r\n250 RSET\r\n")
            eq((c.sock.version(), c.sock.cipher()[0].split("-")[-3:]), ("TLSv1.2", ["AES256", "GCM", "SHA384"]))
            eq(c.mail(mail), [RCPT_OK, MAIL_OK])
            eq(up.conns[0]["mail"], mail)
            assert "(secured using TLS)" in b.output()


@test
def refuses_weak_tls():
    for key, auth in (RSA, "RSA"), (P384, "ECDSA"):
        with Barid(mode="", tls=key) as b:
            for ciphers in ("AES128-SHA", "AES128-GCM-SHA256", "DHE-RSA-AES128-GCM-SHA256",
                            "ECDHE-%s-AES128-SHA256" % auth, "ECDHE-%s-CHACHA20-POLY1305" % auth,
                            "ECDHE-%s-AES128-GCM-SHA256" % auth):
                try:
                    Client(b).starttls(ciphers + ":@SECLEVEL=0")
                except ssl.SSLError:
                    continue
                assert False, ciphers
            Client(b).starttls("ECDHE-%s-AES256-GCM-SHA384" % auth)


def chain(d, ca):
    """makes a P-384 key in d, with a certificate for it from a CA with this kind of key, and returns
    the [ssl] settings for them: the certificate file has the CA's certificate after the server's"""
    def openssl(*args):
        subprocess.run(("openssl",) + args, cwd=d, check=True, capture_output=True)
    openssl("req", "-x509", "-nodes", "-subj", "/CN=ca.example", "-keyout", "ca.key", "-out", "ca.crt", "-newkey", *ca)
    openssl("req", "-nodes", "-subj", "/CN=mx.example.com", "-keyout", "tls.key", "-out", "tls.csr", "-newkey", *P384)
    openssl("x509", "-req", "-in", "tls.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-out", "tls.crt")
    with open(d + "/tls.crt", "ab") as f, open(d + "/ca.crt", "rb") as ca_crt:
        f.write(ca_crt.read())
    return "[ssl]\ncert = %s/tls.crt\nkey = %s/tls.key\n" % (d, d)


@test
def prefers_p384():
    # the key exchange is over P-384, or over X25519 with a client that doesn't have P-384
    with Barid(mode="", tls=RSA) as b:
        for curves, bits in ("X25519:P-256:P-384", 384), ("P-256:X25519", 253), ("P-256:P-521", 0):
            out = subprocess.run(["openssl", "s_client", "-starttls", "smtp", "-tls1_2", "-groups", curves,
                                  "-connect", "127.0.0.1:%d" % b.port], stdin=subprocess.DEVNULL, capture_output=True)
            assert (b"%d bits" % bits if bits else b"no peer certificate available") in out.stdout, (curves, out)
        Client(b).starttls(curve="X25519")


@test
def logs_who_gets_no_tls():
    with Barid(mode="", tls=RSA) as b:
        c = Client(b, b"EHLO fine.example")
        c.starttls()
        c.close()
        try:
            Client(b, b"EHLO old.example").starttls("AES128-SHA:@SECLEVEL=0")
        except ssl.SSLError:
            pass
        wait_for(b, "No TLS with 127.0.0.1 (EHLO old.example): it offered nothing that barid supports")
        c = Client(b, b"EHLO gone.example")
        eq(c.cmd(b"STARTTLS")[:4], b"220 ")
        c.close()
        wait_for(b, "No TLS with 127.0.0.1 (EHLO gone.example): it hung up")
        # this one doesn't know who signed the certificate, says so, and is gone right away
        c = Client(b, b"EHLO strict.example")
        eq(c.cmd(b"STARTTLS")[:4], b"220 ")
        hello = ssl.MemoryBIO()
        try:
            ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), hello, server_hostname="mx.example.com").do_handshake()
        except ssl.SSLWantReadError:
            pass
        c.sock.sendall(hello.read())
        answer = b""
        while not answer.endswith(b"\x0e\0\0\0"):     # ServerHelloDone
            answer += c.sock.recv(65536)
        c.sock.sendall(b"\x15\3\3\0\2\2\x30")
        c.close()
        wait_for(b, "No TLS with 127.0.0.1 (EHLO strict.example): it gave up with TLS alert 48")
        eq(b.output().count("No TLS"), 3)


@test
def refuses_p256_keys():
    # barid doesn't start with one, not even if it is the key of an intermediate certificate
    b = Barid(mode="", tls=P256)
    assert b.proc.wait(10) != 0
    assert "uses a curve other than P-384" in b.output(), b.output()
    for ca in P256, P384:
        with tempfile.TemporaryDirectory(prefix="barid-ca-") as d:
            b = Barid(mode="", conf=chain(d, ca))
            if ca == P256:
                assert b.proc.wait(10) != 0
                assert "Can't use 1 of the certificates" in b.output(), b.output()
                continue
            with b:
                Client(b).starttls()


@test
def settings():
    good = "[forward]\nhost = 127.0.0.1\nport = 25\n"
    for mode, conf in (("mode = forward", ""), ("mode = forward", "[forward]\nhost = 127.0.0.1\n"),
                       ("mode = forward", "[forward]\nport = 25\n"), ("mode = forward", good.replace("25", "0")),
                       ("mode = forward", good.replace("25", "65536")), ("mode = forward", good.replace("25", "smtp")),
                       ("mode = forward", good.replace("127.0.0.1", "")), ("mode = forward", good + "tls = true\n"),
                       ("mode = foward", good), ("", "[ssl]\ncert = barid.ini\nkey = barid.ini\n"),
                       ("", "[ssl]\ncert = barid.ini\n")):
        b = Barid(mode=mode, conf=conf)
        assert b.proc.wait(10) != 0
        assert "Not starting because of configuration errors" in b.output()


@test
def mbox_is_still_the_default():
    with Barid(mode="", stores=["c"]) as b:
        c = Client(b)
        eq(c.hello, b"250-barid mail server\r\n250 RSET\r\n")
        eq(c.cmd(b"MAIL FROM:<>")[:3], b"501")
        eq(c.cmd(b"MAIL FROM:<a@b.example> BODY=8BITMIME")[:3], b"501")
        eq(c.mail(b"a\r\nFrom b\nFrom c\r\n..d\r\n"), [b"250 OK\r\n"] * 2)
        with open(b.dir + "/c", "rb") as f:
            head, _, mail = f.read().partition(b"\n")
        eq((head[:17], mail), (b"From a@b.example ", b"a\n>From b\n>From c\n.d\n\n"))


def run(name):
    start = time.time()
    try:
        TESTS[name]()
        return "OK    %s (%.1f s)" % (name, time.time() - start)
    except Exception as e:
        return "FAIL  %s: %s %s" % (name, type(e).__name__, e)


if __name__ == "__main__":
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        results = []
        for result in pool.map(run, ARGS[1:] or TESTS):
            print(result, flush=True)
            results.append(result)
    os._exit(any(r.startswith("FAIL") for r in results))
