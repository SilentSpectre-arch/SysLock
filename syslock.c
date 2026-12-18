#define _GNU_SOURCE
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif
#ifndef ENABLE_EXTENDED_FLAGS
#define ENABLE_EXTENDED_FLAGS 0x0080
#endif
#ifndef ENABLE_VIRTUAL_TERMINAL_INPUT
#define ENABLE_VIRTUAL_TERMINAL_INPUT 0x0200
#endif
#else
#include <fcntl.h>
#include <signal.h>
#include <termios.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/types.h>
#ifdef __linux__
#include <linux/vt.h>
#define SYSLOCK_HAVE_VT 1
#endif
#endif

#define KEYBUF_LEN 64
#define UNLOCK_KEY "hello"


static const unsigned char KEY[KEYBUF_LEN] = { 'h', 'e', 'l', 'l', 'o' };

static char g_input[KEYBUF_LEN];
static int  g_overlong;
static int  g_force_stdin;
static int  g_tty_locked;
static int  g_sig_blocked;

#ifdef _WIN32
static HANDLE g_hin;
static HANDLE g_hout;
static int    g_in_console;
static int    g_out_console;
static int    g_vt_out;
static int    g_lockws;
static DWORD  g_saved_in_mode;
static DWORD  g_saved_out_mode;
#else
static struct termios g_saved;
static sigset_t       g_oldmask;
static int g_tty_fd   = -1;
static int g_in_fd;
static int g_out_fd;
static int g_on_vt;
static int g_vt_locked;
#endif

static void wipe(void *p, size_t n)
{
	volatile unsigned char *v = (volatile unsigned char *)p;

	while (n--)
		*v++ = 0;
}

static int input_matches(void)
{
	unsigned char diff = (unsigned char)(g_overlong != 0);
	size_t i;

	for (i = 0; i < KEYBUF_LEN; i++)
		diff |= (unsigned char)g_input[i] ^ KEY[i];
	return diff == 0;
}

static void out(const char *fmt, ...)
{
	char    buf[1024];
	int     len;
	va_list ap;

	va_start(ap, fmt);
	len = vsnprintf(buf, sizeof buf, fmt, ap);
	va_end(ap);
	if (len <= 0)
		return;
	if (len >= (int)sizeof buf)
		len = (int)sizeof buf - 1;
#ifdef _WIN32
	{
		DWORD written = 0;

		if (g_out_console)
			WriteConsoleA(g_hout, buf, (DWORD)len, &written, NULL);
		else
			WriteFile(g_hout, buf, (DWORD)len, &written, NULL);
	}
#else
	{
		ssize_t rc = write(g_out_fd, buf, (size_t)len);

		(void)rc;
	}
#endif
}

static void usage(int code)
{
	FILE *fp = code == 0 ? stdout : stderr;

	fprintf(fp,
	    "syslock - kernel-assisted console lock\n"
	    "\n"
	    "usage: syslock [--stdin]"
#ifdef _WIN32
	    " [--lockws]"
#endif
	    "\n"
	    "\n"
	    "Locks the current console: keystrokes are hidden, break signals\n"
	    "are blocked and, on Linux, the kernel refuses VT switching when\n"
	    "permitted. Type the key and press Enter to unlock.\n"
	    "\n"
	    "  --stdin   read the key from stdin instead of the terminal\n"
	    "            (for scripting; disables terminal locking)\n"
#ifdef _WIN32
	    "  --lockws  also lock the workstation (Win+L); the Windows\n"
	    "            password unlocks Windows, this key the console\n"
#endif
	    );
	exit(code);
}

static void setup_io(void)
{
#ifdef _WIN32
	HANDLE std;
	DWORD  m = 0;


	if (!g_force_stdin) {
		std = GetStdHandle(STD_INPUT_HANDLE);
		if (std != NULL && std != INVALID_HANDLE_VALUE &&
		    GetConsoleMode(std, &m))
			g_hin = std;
		else
			g_hin = CreateFileW(L"CONIN$",
			    GENERIC_READ | GENERIC_WRITE,
			    FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
			    OPEN_EXISTING, 0, NULL);
		if (g_hin == NULL || g_hin == INVALID_HANDLE_VALUE)
			g_hin = std;
	} else {
		g_hin = GetStdHandle(STD_INPUT_HANDLE);
	}

	g_in_console = g_hin != NULL && g_hin != INVALID_HANDLE_VALUE &&
	    GetConsoleMode(g_hin, &m) ? 1 : 0;

	if (g_in_console) {
		g_hout = CreateFileW(L"CONOUT$",
		    GENERIC_READ | GENERIC_WRITE,
		    FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
		    0, NULL);
		if (g_hout == NULL || g_hout == INVALID_HANDLE_VALUE)
			g_hout = NULL;
		g_out_console = g_hout != NULL &&
		    GetConsoleMode(g_hout, &m) ? 1 : 0;
	}
	if (!g_out_console)
		g_hout = GetStdHandle(STD_OUTPUT_HANDLE);

	if (!g_force_stdin && !g_in_console)
		out("syslock: no console found; "
		    "terminal protections unavailable\n");
#else
	if (!g_force_stdin) {
		if (isatty(STDIN_FILENO))
			g_tty_fd = STDIN_FILENO;
		else
			g_tty_fd = open("/dev/tty", O_RDWR);
	}
	g_in_fd  = g_tty_fd >= 0 ? g_tty_fd : STDIN_FILENO;
	g_out_fd = g_tty_fd >= 0 ? g_tty_fd : STDOUT_FILENO;

	if (!g_force_stdin && g_tty_fd < 0)
		out("syslock: no controlling terminal; "
		    "terminal protections unavailable\n");
#endif
}

static void lock_memory(void)
{
#ifdef _WIN32
	(void)VirtualLock(g_input, sizeof g_input);
#else
	(void)mlock(g_input, sizeof g_input);
#endif
}

#ifdef _WIN32
static BOOL WINAPI ctrl_handler(DWORD type)
{
	(void)type;
	return TRUE;
}
#endif

static void signals_lock(void)
{
#ifdef _WIN32
	g_sig_blocked = SetConsoleCtrlHandler(ctrl_handler, TRUE) ? 1 : 0;
#else
	sigset_t all;

	sigfillset(&all);
	sigdelset(&all, SIGKILL);
	sigdelset(&all, SIGSTOP);
	if (sigprocmask(SIG_BLOCK, &all, &g_oldmask) == 0)
		g_sig_blocked = 1;
#endif
}

static void tty_lock(void)
{
#ifdef _WIN32
	DWORD m;


	if (!g_in_console || !GetConsoleMode(g_hin, &m))
		return;
	g_saved_in_mode = m;
	m &= ~(DWORD)(ENABLE_ECHO_INPUT | ENABLE_VIRTUAL_TERMINAL_INPUT);
	m |= ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT | ENABLE_EXTENDED_FLAGS;
	if (!SetConsoleMode(g_hin, m))
		return;
	g_tty_locked = 1;


	if (g_out_console && GetConsoleMode(g_hout, &g_saved_out_mode)) {
		DWORD om = g_saved_out_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING;

		if (SetConsoleMode(g_hout, om))
			g_vt_out = 1;
	}
#else
	if (g_tty_fd < 0 || tcgetattr(g_tty_fd, &g_saved) != 0)
		return;
	{
		struct termios t = g_saved;

		t.c_lflag &= ~(tcflag_t)(ECHO | ECHONL | ISIG | IEXTEN);
		if (tcsetattr(g_tty_fd, TCSAFLUSH, &t) == 0)
			g_tty_locked = 1;
	}
#endif
}

#ifndef _WIN32
static void vt_lock(void)
{
#ifdef SYSLOCK_HAVE_VT
	struct vt_mode vtm;

	if (g_tty_fd >= 0 && ioctl(g_tty_fd, VT_GETMODE, &vtm) == 0) {
		g_on_vt = 1;
		if (ioctl(g_tty_fd, VT_LOCKSWITCH, 0UL) == 0)
			g_vt_locked = 1;
	}
#endif
}
#endif

#ifdef _WIN32

static int read_key_console(void)
{
	char  buf[256];
	DWORD n = 0;
	int   enter;

	wipe(g_input, sizeof g_input);
	g_overlong = 0;

	for (;;) {
		if (!ReadConsoleA(g_hin, buf, (DWORD)sizeof buf, &n, NULL) ||
		    n == 0)
			return 0;

		enter = buf[n - 1] == '\n' || buf[n - 1] == '\r';
		while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r'))
			n--;

		if (n >= KEYBUF_LEN) {
			g_overlong = 1;
			memcpy(g_input, buf, (size_t)KEYBUF_LEN - 1);
			g_input[KEYBUF_LEN - 1] = '\0';
		} else if (n > 0 && !g_overlong) {
			memcpy(g_input, buf, (size_t)n);
			g_input[n] = '\0';
		}

		if (enter)
			return 1;
	}
}
#endif

static int read_key(void)
{
	size_t n = 0;

#ifdef _WIN32
	if (g_in_console)
		return read_key_console();
#endif
	wipe(g_input, sizeof g_input);
	g_overlong = 0;

	for (;;) {
		unsigned char c;
#ifdef _WIN32
		DWORD rn = 0;
		int   r;

		if (!ReadFile(g_hin, &c, 1, &rn, NULL))
			return 0;
		r = (int)rn;
#else
		ssize_t r = read(g_in_fd, &c, 1);
#endif
		if (r == 0)
			return 0;
		if (r < 0) {
			if (errno == EINTR)
				continue;
			return 0;
		}
		if (c == '\n' || c == '\r')
			break;
		if (c == 0x7f || c == '\b') {
			if (n > 0)
				g_input[--n] = '\0';
			continue;
		}
		if (c < 0x20)
			continue;
		if (n + 1 >= KEYBUF_LEN) {
			g_overlong = 1;
			continue;
		}
		g_input[n++] = (char)c;
		g_input[n] = '\0';
	}
	return 1;
}

static void draw_lock_screen(void)
{
#ifdef _WIN32
	const char *term = g_tty_locked ? "echo off"
	    : g_in_console ? "not locked" : "n/a";

	if (g_in_console && g_out_console) {
		if (g_vt_out)
			out("\033[2J\033[H\033[?25l");
		out("+--------------------------------------------------------------+\n");
		out("|                         SYSTEM LOCKED                        |\n");
		out("+--------------------------------------------------------------+\n");
		out("\n");
		out("  terminal input : %-16s (keystrokes hidden)\n", term);
		out("  ctrl events    : %-16s (Ctrl-C, Ctrl-Break)\n",
		    g_sig_blocked ? "suppressed" : "NOT SUPPRESSED");
		out("  session lock   : %-16s (Win+L equivalent)\n",
		    g_lockws ? "sent" : "n/a");
		out("\n");
		out("  Enter the key to unlock.\n\n  key: ");
	} else {
		out("syslock: locked (terminal: %s, ctrl events: %s)\n",
		    term, g_sig_blocked ? "suppressed" : "not suppressed");
		out("key: ");
	}
#else
	const char *vt = g_vt_locked ? "locked"
	    : g_on_vt     ? "denied (needs root)"
	                  : "n/a";
	const char *term = g_tty_locked ? "echo off"
	    : g_tty_fd >= 0 ? "not locked"
	                    : "n/a";

	if (g_tty_fd >= 0) {
		out("\033[2J\033[H\033[?25l");
		out("+--------------------------------------------------------------+\n");
		out("|                         SYSTEM LOCKED                        |\n");
		out("+--------------------------------------------------------------+\n");
		out("\n");
		out("  terminal input : %-16s (keystrokes hidden)\n", term);
		out("  break signals  : %-16s (Ctrl-C, Ctrl-Z, SIGHUP, SIGTERM)\n",
		    g_sig_blocked ? "blocked" : "NOT BLOCKED");
		out("  VT switching   : %-16s (Ctrl-Alt-Fn)\n", vt);
		out("\n");
		out("  Enter the key to unlock.\n\n  key: ");
	} else {
		out("syslock: locked (terminal: %s, signals: %s, "
		    "VT switching: %s)\n", term,
		    g_sig_blocked ? "blocked" : "not blocked", vt);
		out("key: ");
	}
#endif
}

static void do_unlock(void)
{
	wipe(g_input, sizeof g_input);

#ifdef _WIN32
	if (g_tty_locked) {
		SetConsoleMode(g_hin, g_saved_in_mode);
		g_tty_locked = 0;
	}
	if (g_vt_out) {
		out("\033[?25h\033[2J\033[H");
		SetConsoleMode(g_hout, g_saved_out_mode);
		g_vt_out = 0;
	}
	if (g_sig_blocked) {
		SetConsoleCtrlHandler(ctrl_handler, FALSE);
		g_sig_blocked = 0;
	}
#else
	if (g_tty_locked) {
		tcsetattr(g_tty_fd, TCSAFLUSH, &g_saved);
		g_tty_locked = 0;
	}
#ifdef SYSLOCK_HAVE_VT
	if (g_vt_locked) {
		ioctl(g_tty_fd, VT_UNLOCKSWITCH, 0UL);
		g_vt_locked = 0;
	}
#endif
	if (g_tty_fd >= 0)
		dprintf(g_tty_fd, "\033[?25h\033[2J\033[H");

	if (g_sig_blocked) {
		sigprocmask(SIG_SETMASK, &g_oldmask, NULL);
		g_sig_blocked = 0;
	}
#endif
}

int main(int argc, char **argv)
{
	int attempts = 0;
	int i;

	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--stdin") == 0)
			g_force_stdin = 1;
		else if (strcmp(argv[i], "--lockws") == 0) {
#ifdef _WIN32
			g_lockws = 1;
#else
			fprintf(stderr,
			    "syslock: --lockws is only available on Windows\n");
			return 2;
#endif
		} else if (strcmp(argv[i], "-h") == 0 ||
		           strcmp(argv[i], "--help") == 0)
			usage(0);
		else {
			fprintf(stderr, "syslock: unknown option '%s'\n",
			    argv[i]);
			usage(2);
		}
	}

	setup_io();
	lock_memory();
	signals_lock();
	tty_lock();
#ifndef _WIN32
	vt_lock();
#endif
	draw_lock_screen();

#ifdef _WIN32
	if (g_lockws && !LockWorkStation())
		out("syslock: LockWorkStation failed (error %lu)\n",
		    (unsigned long)GetLastError());
#endif

	for (;;) {
		if (!read_key()) {
			out("\nsyslock: input closed while locked; "
			    "console restored\n");
			do_unlock();
			return 2;
		}
		attempts++;

		if (input_matches()) {
			do_unlock();
			out("syslock: unlocked after %d attempt%s\n",
			    attempts, attempts == 1 ? "" : "s");
			return 0;
		}

		wipe(g_input, sizeof g_input);
		out("\n  wrong key (attempt %d)\n\n  key: ", attempts);
	}
}
