#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
# SPDX-License-Identifier: Apache-2.0
"""A coordinator and a sleepy end device on a simulated radio, without Docker.

Builds the images and runs, for a ZNP and then an EZSP coordinator (a few minutes in all):

  joins     (ZNP) the network opens, the device joins and is interviewed, the
            network closes; again and again
  requests  some hundred data requests of the host: to the sleeping device, to
            an address nobody has, broadcasts, fragmented ones, more at once
            than the NCP takes, and to the device after it is gone

After the requests every stack buffer must be back, and no image may have
stopped: they are built with assertions and CONFIG_ZIGBEE_BUF_DEBUG.

    ZEPHYR_BASE=... python3 tests/sim/run.py [--build-dir DIR] [--no-build]
                                             [--joins N] [--only znp|ezsp]

Run it with the python that has Zephyr's requirements. Extra cmake arguments,
such as -DZEPHYR_MODULES=..., come from the CMAKE_ARGS environment variable.
"""

import argparse
import os
import random
import re
import select
import shlex
import shutil
import struct
import subprocess
import sys
import time
import tty

HERE = os.path.dirname(os.path.abspath(__file__))
MODULE = os.path.dirname(os.path.dirname(HERE))
SAMPLES = os.path.join(MODULE, "samples")
SAMPLE = os.path.join(SAMPLES, "native_sim_socket")
RADIO = os.path.join(SAMPLE, "boards", "native_sim_native_64.overlay")


class Failure(Exception):
    pass


class Lost(Failure):
    """The device did not get through; it can be started again."""


def check(condition, text, kind=Failure):
    if not condition:
        raise kind(text)


# Build -------------------------------------------------------------------

def run_logged(cmd, log):
    with open(log, "a") as out:
        if subprocess.call(cmd, stdout=out, stderr=subprocess.STDOUT) != 0:
            raise Failure("command failed, see %s" % log)


def build(build_dir, name, app, args):
    out = os.path.join(build_dir, name)
    log = out + ".log"
    if os.path.exists(log):
        os.remove(log)
    print("build", name, flush=True)
    cmake = ["cmake", "-GNinja", "-S", app, "-B", out, "-DBOARD=native_sim/native/64",
             "-DZEPHYR_EXTRA_MODULES=" + MODULE]
    if sys.platform == "darwin":
        cmake.append("-DNATIVE_SIM_EXPERIMENTAL_MACOS=ON")
    cmake += args + shlex.split(os.environ.get("CMAKE_ARGS", ""))
    run_logged(cmake, log)
    run_logged(["ninja", "-C", out], log)


def build_all(build_dir):
    common = os.path.join(HERE, "debug.conf")
    # native_sim is built with the compiler of the computer.
    os.environ.setdefault("ZEPHYR_TOOLCHAIN_VARIANT", "host")
    for ncp in ("znp", "ezsp"):
        build(build_dir, "coordinator_" + ncp, os.path.join(HERE, "coordinator"), [
            "-DCONF_FILE=" + os.path.join(SAMPLE, "prj.conf"),
            "-DEXTRA_CONF_FILE=%s;%s" % (os.path.join(SAMPLE, "coordinator_%s.conf" % ncp),
                                         common),
            "-DEXTRA_DTC_OVERLAY_FILE=%s;%s" % (RADIO,
                                                os.path.join(SAMPLE, "coordinator.overlay"))])
    build(build_dir, "end_device", os.path.join(HERE, "end_device"), [
        "-DCONF_FILE=" + os.path.join(SAMPLES, "switch", "prj.conf"),
        "-DEXTRA_CONF_FILE=%s;%s" % (os.path.join(HERE, "ed.conf"), common),
        "-DEXTRA_DTC_OVERLAY_FILE=" + RADIO])
    print("build medium", flush=True)
    sources = [os.path.join(MODULE, "tests", *p) for p in (
        ("host_socket_coordinator", "daemon_main.c"),
        ("host_socket_coordinator", "coord_logic.c"),
        ("host_socket_coordinator", "coord_ccm.c"),
        ("common", "zb_native_sim_socket_medium.c"),
        ("common", "zb_native_sim_socket_medium_model.c"))]
    run_logged([os.environ.get("CC", "cc"), "-std=c17", "-O1",
                "-I" + os.path.join(MODULE, "include"),
                "-I" + os.path.join(MODULE, "tests", "common"),
                "-I" + os.path.join(MODULE, "tests", "host_socket_coordinator")]
               + sources + ["-o", os.path.join(build_dir, "medium")],
               os.path.join(build_dir, "medium.log"))


# The simulation ----------------------------------------------------------

class Node:
    """A native_sim program. Its console is a pty, so that it is not buffered."""

    def __init__(self, exe, args, cwd):
        os.makedirs(cwd, exist_ok=True)
        master, slave = os.openpty()
        tty.setraw(slave)
        self.proc = subprocess.Popen([exe] + args, cwd=cwd, stdin=subprocess.DEVNULL,
                                     stdout=slave, stderr=slave)
        os.close(slave)
        self.fd = master
        self.log = open(os.path.join(cwd, "log"), "wb")
        self.text = b""

    def drain(self):
        while self.fd is not None and select.select([self.fd], [], [], 0)[0]:
            try:
                data = os.read(self.fd, 65536)
            except OSError:
                data = b""
            if not data:
                os.close(self.fd)
                self.fd = None
                break
            self.log.write(data)
            self.log.flush()
            self.text = (self.text + data)[-20000:]

    def stopped(self):
        """Why the program no longer works, or None."""
        self.drain()
        marks = (b"ASSERTION FAIL", b"FATAL ERROR", b"release of ")
        found = [at for at in (self.text.find(mark) for mark in marks) if at >= 0]
        if found:
            start = self.text.rfind(b"\n", 0, min(found)) + 1
            return self.text[start:start + 400].decode(errors="replace")
        if self.proc.poll() is not None:
            return "exited with %d" % self.proc.returncode
        return None

    def kill(self):
        self.drain()
        self.proc.kill()
        self.proc.wait()
        self.log.close()
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


class Daemon:
    """The medium. It logs every frame, straight to a file: a console that is
    not read in time would block it, and a transmit result that comes late is
    a lost frame to the radio driver of the sender."""

    def __init__(self, exe, args, cwd):
        os.makedirs(cwd, exist_ok=True)
        self.path = os.path.join(cwd, "log")
        with open(self.path, "wb") as log:
            self.proc = subprocess.Popen([exe] + args, cwd=cwd, stdin=subprocess.DEVNULL,
                                         stdout=log, stderr=log)

    def drain(self):
        pass

    def kill(self):
        self.proc.kill()
        self.proc.wait()

    def repeats(self):
        """Frames with an acknowledgement request, and how many of them were
        sent again although the medium had reported them acknowledged."""
        last, result = {}, {}
        frames = repeated = 0
        with open(self.path, "rb") as log:
            for line in log:
                sent = re.search(rb"recv TX .*node=(0x\w+).* psdu=([0-9a-f]+)", line)
                if sent:
                    node, psdu = sent.group(1), sent.group(2)
                    if int(psdu[:2], 16) & 0x20:
                        frames += 1
                        repeated += last.get(node) == psdu and result.get(node) == b"ok"
                        last[node] = psdu
                        result.pop(node, None)
                    continue
                status = re.search(rb"reply STATUS node=(0x\w+).* tx-result=(\w+)", line)
                if status:
                    result.setdefault(status.group(1), status.group(2))
        return frames, repeated


class Sim:
    def __init__(self, build_dir, ncp):
        self.build = build_dir
        self.run = os.path.join(build_dir, "run_" + ncp)
        shutil.rmtree(self.run, ignore_errors=True)
        os.makedirs(self.run)
        port = random.randrange(20000, 30000)
        self.radio = ["--ieee802154-medium-host=127.0.0.1",
                      "--ieee802154-medium-port=%d" % port]
        self.medium = Daemon(os.path.join(build_dir, "medium"),
                             ["--bind-port", str(port), "--relay-only"], self.run + "/medium")
        self.ed = None
        self.eds = 0
        self.co = None
        time.sleep(0.5)
        self.co = Node(os.path.join(build_dir, "coordinator_" + ncp, "zephyr", "zephyr.exe"),
                       self.radio, self.run + "/coordinator")
        end = time.time() + 10
        while b"uart_1 connected to pseudotty: " not in self.co.text:
            check(time.time() < end, "no UART of the coordinator")
            self.co.drain()
            time.sleep(0.05)
        pty = self.co.text.split(b"uart_1 connected to pseudotty: ")[1].split()[0]
        self.uart = os.open(pty.decode(), os.O_RDWR | os.O_NOCTTY)
        tty.setraw(self.uart)

    def pump(self, seconds=0.02):
        """Keep every console read; return what the coordinator's UART sent."""
        consoles = [node.fd for node in (self.co, self.ed) if node and node.fd is not None]
        ready = select.select([self.uart] + consoles, [], [], seconds)[0]
        data = os.read(self.uart, 4096) if self.uart in ready else b""
        for node in (self.co, self.ed):
            if node is None:
                continue
            node.drain()
        why = self.co.stopped()
        check(why is None, "the coordinator stopped: %s" % why)
        if self.ed is not None:
            why = self.ed.stopped()
            check(why is None, "the end device stopped: %s" % why)
        return data

    def ed_start(self):
        self.eds += 1
        self.ed = Node(os.path.join(self.build, "end_device", "zephyr", "zephyr.exe"),
                       self.radio, "%s/ed%d" % (self.run, self.eds))

    def ed_stop(self):
        if self.ed is not None:
            self.ed.kill()
            self.ed = None

    def buffers(self):
        found = re.findall(rb"ZBUF (\d+) (\d+) (\d+) (\d+) (\d+)\r?\n", self.co.text)
        check(found, "no buffer report of the coordinator")
        return tuple(int(x) for x in found[-1])

    def close(self):
        self.ed_stop()
        for node in (self.co, self.medium):
            if node is not None:
                node.kill()


class Host:
    """What the two protocols share: a queue of what the coordinator sent."""

    def __init__(self, sim):
        self.sim = sim
        self.queue = []

    def wait(self, match, seconds):
        end = time.time() + seconds
        while True:
            for i, item in enumerate(self.queue):
                if match(item):
                    return self.queue.pop(i)
            if time.time() > end:
                return None
            self.feed(self.sim.pump())

    def idle(self, seconds):
        self.wait(lambda item: False, seconds)


# ZNP ---------------------------------------------------------------------

def u16(value):
    return struct.pack("<H", value)


class Znp(Host):
    FULL = 0x11  # ZBufferFull

    def __init__(self, sim):
        super().__init__(sim)
        self.buf = b""
        self.tsn = 0
        self.repeated = 0

    def feed(self, data):
        self.buf += data
        while True:
            start = self.buf.find(b"\xfe")
            if start < 0:
                self.buf = b""
                return
            self.buf = self.buf[start:]
            if len(self.buf) < 5 or len(self.buf) < self.buf[1] + 5:
                return
            n = self.buf[1]
            self.queue.append((self.buf[2], self.buf[3], self.buf[4:4 + n]))
            self.buf = self.buf[n + 5:]

    def send(self, c0, c1, data=b""):
        frame = bytes([len(data), c0, c1]) + data
        fcs = 0
        for b in frame:
            fcs ^= b
        os.write(self.sim.uart, b"\xfe" + frame + bytes([fcs]))

    def sreq(self, sub, cmd, data=b"", seconds=10):
        self.send(0x20 | sub, cmd, data)
        rsp = self.wait(lambda m: m[0] == 0x60 | sub and m[1] == cmd, seconds)
        check(rsp is not None, "no SRSP %02x %02x" % (sub, cmd))
        return rsp[2]

    def areq(self, sub, cmd, seconds):
        rsp = self.wait(lambda m: m[0] == 0x40 | sub and m[1] == cmd, seconds)
        return None if rsp is None else rsp[2]

    def form(self):
        self.sreq(1, 0x01)
        self.sreq(0x0F, 0x08, bytes([1]) + struct.pack("<I", 1 << 11))
        self.sreq(5, 0x40, u16(100), 15)
        end = time.time() + 30
        while True:
            check(time.time() < end, "no network")
            state = self.areq(5, 0xC0, 1)
            if state and state[0] == 9:
                break
        clusters = [0, 3, 4, 5, 6, 8]
        lists = b"".join([bytes([len(clusters)])] + [u16(c) for c in clusters]) * 2
        check(self.sreq(4, 0x00, bytes([1]) + u16(0x104) + u16(5) + bytes([0, 0]) + lists)
              == b"\0", "AF register failed")

    def permit(self, seconds):
        # A full NCP is asked again, as a host does it.
        end = time.time() + 30
        while self.sreq(5, 0x36, bytes([0x0F]) + u16(0xFFFC) + bytes([seconds, 0])) != b"\0":
            check(time.time() < end, "permit joining refused, buffers %s" % (
                self.sim.buffers(),))
            self.repeated += 1
            self.idle(0.5)

    def join(self):
        """Wait for the device started by sim.ed_start(); return its address."""
        ind = self.areq(5, 0xCA, 30)
        check(ind is not None, "the device did not join", Lost)
        # Before its announcement the device may not have the network key yet.
        check(self.areq(5, 0xC1, 20) is not None, "no announcement of the device", Lost)
        return struct.unpack("<H", ind[:2])[0]

    def interview(self, nwk):
        to = u16(nwk) + u16(nwk)
        for cmd, rsp, data, what in ((0x05, 0x85, to, "Active_EP"),
                                     (0x02, 0x82, to, "Node_Desc"),
                                     (0x04, 0x84, to + b"\x01", "Simple_Desc")):
            for attempt in range(3):
                self.sreq(5, cmd, data)
                answer = self.areq(5, rsp, 10)
                if answer is not None:
                    break
                self.repeated += 1
            check(answer is not None and answer[2] == 0, "%s of the device failed" % what)
        # A full NCP is asked again, as a host does it.
        end = time.time() + 30
        while True:
            tsn = self.request(nwk, self.read_basic(), ack=True)
            check(tsn is not None, "the read was refused")
            status = self.confirm(tsn, 40)
            if status != self.FULL:
                break
            check(time.time() < end, "the NCP stays full, buffers %s" % (self.sim.buffers(),))
            self.idle(0.5)
        check(status == 0, "the read was not confirmed: %s" % status)
        check(self.areq(4, 0x81, 15) is not None, "no answer to the read")

    def read_basic(self, pad=0):
        return bytes([0x00, self.tsn, 0x00, 4, 0, 5, 0]) + b"\0\0" * pad

    def request(self, nwk, payload, ack=False):
        """AF_DATA_REQUEST. The transaction number if a confirm will follow."""
        self.tsn = (self.tsn + 1) & 0xFF
        tsn = self.tsn
        status = self.sreq(4, 0x01, u16(nwk) + bytes([1, 1]) + u16(0)
                           + bytes([tsn, 0x10 if ack else 0, 30, len(payload)]) + payload)
        return tsn if status == b"\0" else None

    def confirm(self, tsn, seconds):
        rsp = self.wait(lambda m: m[0] == 0x44 and m[1] == 0x80 and m[2][2] == tsn, seconds)
        return None if rsp is None else rsp[2][0]


# EZSP over ASH -----------------------------------------------------------

def crc_ccitt(data):
    crc = 0xFFFF
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021 if crc & 0x8000 else crc << 1) & 0xFFFF
    return crc


def randomize(data):
    out, r = bytearray(), 0x42
    for byte in data:
        out.append(byte ^ r)
        r = (r >> 1) ^ 0xB8 if r & 1 else r >> 1
    return bytes(out)


class Ezsp(Host):
    FULL = None  # a full NCP refuses at once

    def __init__(self, sim):
        super().__init__(sim)
        self.buf = b""
        self.tx_num = 0
        self.rx_num = 0
        self.seq = 0
        self.tag = 0
        self.extended = False
        self.reset_done = False
        self.acked = 0

    def frame(self, ctrl, data=b""):
        raw = bytes([ctrl]) + data
        crc = crc_ccitt(raw)
        out = bytearray()
        for byte in raw + bytes([crc >> 8, crc & 0xFF]):
            if byte in (0x7E, 0x7D, 0x11, 0x13, 0x18, 0x1A):
                out += bytes([0x7D, byte ^ 0x20])
            else:
                out.append(byte)
        os.write(self.sim.uart, bytes(out) + b"\x7e")

    def feed(self, data):
        self.buf += data
        while b"\x7e" in self.buf:
            raw, self.buf = self.buf.split(b"\x7e", 1)
            raw = raw.split(b"\x1a")[-1]
            out, escape = bytearray(), False
            for byte in raw:
                if escape:
                    out.append(byte ^ 0x20)
                    escape = False
                elif byte == 0x7D:
                    escape = True
                elif byte not in (0x11, 0x13):
                    out.append(byte)
            if len(out) < 3 or crc_ccitt(out) != 0:
                continue
            ctrl, body = out[0], bytes(out[1:-2])
            if ctrl == 0xC1:
                self.reset_done = True
            elif ctrl & 0x80 == 0:
                self.acked = ctrl & 7
                if (ctrl >> 4) & 7 == self.rx_num:
                    self.rx_num = (self.rx_num + 1) & 7
                    self.frame(0x80 | self.rx_num)
                    self.received(randomize(body))
                else:
                    self.frame(0x80 | self.rx_num)
            elif ctrl & 0xE0 == 0x80:
                self.acked = ctrl & 7

    def received(self, data):
        if self.extended:
            seq, control, ident = data[0], data[1], data[3] | data[4] << 8
            body = data[5:]
        else:
            seq, control, ident, body = data[0], data[1], data[2], data[3:]
        callback = control & 0x18 != 0
        self.queue.append((ident, seq, callback, body))

    def command(self, ident, params=b""):
        self.seq = (self.seq + 1) & 0xFF
        seq = self.seq
        if self.extended:
            data = bytes([seq, 0x00, 0x01]) + u16(ident) + params
        else:
            data = bytes([seq, 0x00, ident]) + params
        ctrl = self.tx_num << 4 | self.rx_num
        self.tx_num = (self.tx_num + 1) & 7
        self.frame(ctrl, randomize(data))
        rsp = self.wait(lambda m: m[0] == ident and m[1] == seq and not m[2], 10)
        check(rsp is not None, "no response to EZSP command 0x%04x" % ident)
        return rsp[3]

    def callback(self, ident, seconds, match=lambda body: True):
        rsp = self.wait(lambda m: m[0] == ident and m[2] and match(m[3]), seconds)
        return None if rsp is None else rsp[3]

    def form(self):
        os.write(self.sim.uart, b"\x1a")
        self.frame(0xC0)
        end = time.time() + 10
        while not self.reset_done:
            check(time.time() < end, "no RSTACK")
            self.feed(self.sim.pump())
        version = self.command(0x00, b"\x04")[0]
        self.extended = True
        self.command(0x0000, bytes([version]))
        clusters = [0, 3, 4, 5, 6, 8]
        lists = b"".join(u16(c) for c in clusters)
        check(self.command(0x0002, bytes([1]) + u16(0x104) + u16(5)
                           + bytes([0, len(clusters), len(clusters)]) + lists * 2)[0] == 0,
              "add endpoint failed")
        key = bytes(range(1, 17))
        check(self.command(0x0068, u16(0x0300) + key + key[::-1] + b"\0" + b"\0" * 8)[0] == 0,
              "security state refused")
        status = self.command(0x001E, b"\x11" * 8 + u16(0x1A62) + bytes([0, 11, 0]) + u16(0)
                              + b"\0" + struct.pack("<I", 1 << 11))[0]
        check(status == 0, "form network: status 0x%02x" % status)
        check(self.callback(0x0019, 30, lambda b: b[0] == 0x90) is not None, "no network")

    def permit(self, seconds):
        check(self.command(0x0022, bytes([seconds]))[0] == 0, "permit joining failed")

    def join(self):
        ind = self.callback(0x0024, 30, lambda b: b[10] != 0x02)
        check(ind is not None, "the device did not join", Lost)
        # The announcement: a ZDO message with cluster 0x0013.
        check(self.callback(0x0045, 20, lambda b: b[3:5] == u16(0x0013)) is not None,
              "no announcement of the device", Lost)
        return ind[0] | ind[1] << 8

    def read_basic(self, pad=0):
        return bytes([0x00, self.tag, 0x00, 4, 0, 5, 0]) + b"\0\0" * pad

    def request(self, nwk, payload, ack=False):
        """sendUnicast or sendBroadcast. The tag if a confirm will follow."""
        self.tag = (self.tag + 1) & 0xFF
        tag = self.tag
        aps = u16(0x104) + u16(0) + bytes([1, 1]) + u16(0x0040 if ack else 0) + u16(0) + b"\0"
        tail = bytes([tag, len(payload)]) + payload
        if nwk >= 0xFFF8:
            status = self.command(0x0036, u16(nwk) + aps + b"\x05" + tail)[0]
        else:
            status = self.command(0x0034, b"\0" + u16(nwk) + aps + tail)[0]
        return tag if status == 0 else None

    def confirm(self, tag, seconds):
        body = self.callback(0x003F, seconds, lambda b: b[14] == tag)
        return None if body is None else body[15]


# The tests ---------------------------------------------------------------

def settle(host, baseline, seconds=60):
    """Wait until the buffers are all back."""
    end = time.time() + seconds
    while True:
        host.idle(1.0)
        now = host.sim.buffers()
        if now == baseline:
            return
        check(time.time() < end,
              "buffers not returned: event groups and free packets %s, before %s"
              % (now, baseline))


def join(sim, host):
    """Open the network and start the device; return its address."""
    for attempt in range(3):
        host.queue.clear()
        host.permit(60)
        sim.ed_start()
        try:
            return host.join(), attempt
        except Lost as lost:
            # A device that did not get through is started again, so that one
            # such join is reported and counted; a coordinator that hangs
            # fails every time.
            print("  the device is started again: %s" % lost, flush=True)
            sim.ed_stop()
    raise Failure("the device did not join three times in a row")


def test_joins(sim, host, count):
    started = time.time()
    restarts = 0
    for i in range(count):
        nwk, again = join(sim, host)
        restarts += again
        host.interview(nwk)
        host.permit(0)
        sim.ed_stop()
        print("  join %d of %d ok" % (i + 1, count), flush=True)
    print("  %d joins in %.0f s; %d restarts of the device, %d requests repeated"
          % (count, time.time() - started, restarts, host.repeated), flush=True)
    # A transmit result that comes late now and then makes the coordinator send
    # the association response again, to a device that has switched off, and
    # take it as not delivered. One join of 200 failed so; one of twenty is let
    # pass.
    check(restarts <= max(1, count // 50), "too many joins failed")


class Tally:
    def __init__(self, host):
        self.host = host
        self.sent = self.refused = 0
        self.status = {}
        self.open = []

    def send(self, nwk, payload, ack=False, wait=15):
        """One request. With wait, a full NCP is asked again, as a host does."""
        end = time.time() + 20
        while True:
            tag = self.host.request(nwk, payload, ack)
            self.sent += 1
            if tag is None:
                self.refused += 1
                status = None
            elif not wait:
                self.open.append(tag)
                return
            else:
                status = self.collect(tag, wait)
            if not wait or status not in (None, self.host.FULL):
                return
            check(time.time() < end, "the NCP stays full, buffers %s" % (
                self.host.sim.buffers(),))
            self.host.idle(0.5)

    def collect(self, tag, seconds):
        status = self.host.confirm(tag, seconds)
        check(status is not None, "no confirm of request %d" % tag)
        self.status[status] = self.status.get(status, 0) + 1
        return status

    def collect_open(self):
        for tag in self.open:
            self.collect(tag, 40)
        self.open = []


def test_requests(sim, host, baseline):
    nwk, _ = join(sim, host)
    host.permit(0)
    host.idle(3)
    print("  joined, buffers", sim.buffers(), flush=True)
    tally = Tally(host)

    started = time.time()

    def phase(name):
        print("    %s: %.0f s, buffers %s" % (name, time.time() - started, sim.buffers()),
              flush=True)

    for _ in range(50):
        tally.send(nwk, host.read_basic(), ack=True)
    for _ in range(30):
        tally.send(nwk, host.read_basic())
    good = dict(tally.status)
    check(good.get(0, 0) >= 70, "requests to the device mostly failed: %s" % good)
    phase("to the device")
    for i in range(6):
        tally.send(0x1234, host.read_basic(), ack=i % 2 == 0, wait=0)
    tally.collect_open()
    phase("to nobody")
    for _ in range(6):
        tally.send(0xFFFD, host.read_basic())
    phase("broadcasts")
    for _ in range(6):
        tally.send(nwk, host.read_basic(40), ack=True, wait=30)
    phase("fragmented")
    # More at once than the NCP keeps track of.
    for _ in range(2):
        for _ in range(12):
            tally.send(nwk, host.read_basic(), ack=True, wait=0)
        tally.collect_open()
    phase("bursts")
    # The device is gone: frames wait for a poll that never comes.
    sim.ed_stop()
    for i in range(8):
        tally.send(nwk, host.read_basic(), ack=i < 4, wait=0)
    tally.collect_open()
    phase("device gone")

    print("  %d requests, %d refused at once, confirm statuses %s"
          % (tally.sent, tally.refused,
             {"0x%02x" % k: v for k, v in sorted(tally.status.items())}), flush=True)
    check(tally.sent >= 100, "too few requests")
    check(set(tally.status) - {0}, "no request ended in an error")
    settle(host, baseline)
    print("  all buffers back:", sim.buffers(), flush=True)


def run(build_dir, ncp, joins):
    print(ncp, flush=True)
    sim = Sim(build_dir, ncp)
    try:
        host = Znp(sim) if ncp == "znp" else Ezsp(sim)
        host.form()
        host.idle(8)
        baseline = sim.buffers()
        print("  network formed, buffers", baseline, flush=True)
        if ncp == "znp":
            test_joins(sim, host, joins)
            settle(host, baseline)
            print("  all buffers back:", sim.buffers(), flush=True)
        test_requests(sim, host, baseline)
        # A transmit result that reaches its sender too late makes it send the
        # frame again. A stall of the host machine does that to up to one frame
        # in a hundred; a medium that is blocked does it to six or more.
        frames, repeated = sim.medium.repeats()
        print("  %d of %d acknowledged frames sent again" % (repeated, frames), flush=True)
        check(frames > 300, "too few frames in the log of the medium")
        check(repeated * 100 < 3 * frames, "frames are repeated though they were acknowledged")
    finally:
        sim.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--build-dir", default=os.path.join(MODULE, "build", "sim"))
    parser.add_argument("--no-build", action="store_true")
    parser.add_argument("--joins", type=int, default=20)
    parser.add_argument("--only", choices=("znp", "ezsp"))
    args = parser.parse_args()
    build_dir = os.path.abspath(args.build_dir)
    os.makedirs(build_dir, exist_ok=True)
    started = time.time()
    try:
        if not args.no_build:
            build_all(build_dir)
        for ncp in ("znp", "ezsp"):
            if args.only in (None, ncp):
                run(build_dir, ncp, args.joins)
    except Failure as failure:
        print("FAIL:", failure)
        print("logs under", build_dir)
        return 1
    print("PASS in %.0f s" % (time.time() - started))
    return 0


if __name__ == "__main__":
    sys.exit(main())
