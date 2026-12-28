"""Clocks of its own for one program under test: its date changed, or its clocks as they are after the Mac slept. This Mac's
own clocks are never touched.

A small library, built here with cc, stands in front of the program's clock calls and adds the seconds it finds in a file,
read again at every call. macOS loads such a library only into a program signed without the hardened runtime, so what runs
is a copy of the program, signed again without it.

    clocks = clockshift.Clocks(folder, program)
    p = ts.Pty([clocks.program, ...], {**env, **clocks.env})
    clocks.set(date=-7200)                  # its date is set back two hours, from now on
    clocks.set(date=-7200, asleep=3600)     # ...and then the Mac slept for one: the date and the clock that counts sleep
                                            #    went on, the one that stops meanwhile (the uptime's) didn't
"""
import os
import shutil
import subprocess

SOURCE = r"""
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/* The file's two numbers: seconds to add to the date, and to the clocks that go on while the Mac sleeps. */
static long added(clockid_t c) {
    if (c != CLOCK_REALTIME && c != CLOCK_MONOTONIC && c != CLOCK_MONOTONIC_RAW && c != CLOCK_MONOTONIC_RAW_APPROX) return 0;
    int was = errno, fd = open(getenv("CLOCK_SHIFT") ?: "", O_RDONLY | O_CLOEXEC);
    char b[64] = "", *next = b;
    if (fd >= 0) { ssize_t n = read(fd, b, sizeof b - 1); b[n > 0 ? n : 0] = 0; close(fd); }
    long date = strtol(b, &next, 10), steady = strtol(next, NULL, 10);
    errno = was;
    return c == CLOCK_REALTIME ? date : steady;
}
static int its_timeofday(struct timeval *t, void *z) { int r = gettimeofday(t, z); if (r == 0 && t) t->tv_sec += added(CLOCK_REALTIME); return r; }
static time_t its_time(time_t *t) { time_t v = time(NULL) + added(CLOCK_REALTIME); if (t) *t = v; return v; }
static int its_gettime(clockid_t c, struct timespec *t) { int r = clock_gettime(c, t); if (r == 0) t->tv_sec += added(c); return r; }
static uint64_t its_nanoseconds(clockid_t c) { return clock_gettime_nsec_np(c) + (uint64_t)(added(c) * 1000000000LL); }

#define INSTEAD(its, of) __attribute__((used, section("__DATA,__interpose"))) static const void *for_##of[] = {(const void *)its, (const void *)of}
INSTEAD(its_timeofday, gettimeofday);
INSTEAD(its_time, time);
INSTEAD(its_gettime, clock_gettime);
INSTEAD(its_nanoseconds, clock_gettime_nsec_np);
"""


class Clocks:
    def __init__(self, folder, program):
        os.makedirs(folder)
        source, library, self.file = (os.path.join(folder, n) for n in ("clocks.c", "clocks.dylib", "shift"))
        self.program = os.path.join(folder, os.path.basename(program))
        with open(source, "w") as f:
            f.write(SOURCE)
        shutil.copy(program, self.program)
        for argv in (["/usr/bin/cc", "-dynamiclib", "-fno-builtin", "-o", library, source],
                     ["/usr/bin/codesign", "--force", "--sign", "-", self.program]):
            r = subprocess.run(argv, capture_output=True, text=True)
            if r.returncode != 0:
                raise RuntimeError(f"{argv[0]}: {r.stderr[-800:]}")
        self.env = {"DYLD_INSERT_LIBRARIES": library, "CLOCK_SHIFT": self.file}
        self.set()

    def set(self, date=0, asleep=0):
        """Seconds its date was changed by, and seconds the Mac slept since (.date: what that makes its date ahead of ours)."""
        self.date = date + asleep
        with open(self.file + ".new", "w") as f:
            f.write(f"{self.date} {asleep}\n")
        os.replace(self.file + ".new", self.file)
