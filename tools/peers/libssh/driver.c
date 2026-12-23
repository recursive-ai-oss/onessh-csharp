/*
 * An SSH client over libssh, written for this project from the library's published API documentation, so that the
 * interoperability driver can use it as a peer. The command line is shared with the other drivers here (see ../go/main.go).
 * The server side of the matrix is libssh's own example server.
 *
 * Nothing of the user's own SSH files is read: the configuration is not processed, and the SSH directory and the known hosts
 * files point nowhere.
 */
#include <arpa/inet.h>
#include <libssh/libssh.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static const char *addr, *user, *key_file, *cert_file, *password, *auth = "publickey", *host_key, *kex, *cipher, *mac, *host_alg;
static int compress_on;
static unsigned long long rekey;

static void fail(ssh_session session, const char *what)
{
    fprintf(stderr, "libssh driver: %s: %s\n", what, session != NULL ? ssh_get_error(session) : "");
    exit(255);
}

static void option(ssh_session session, enum ssh_options_e type, const void *value, const char *what)
{
    if (ssh_options_set(session, type, value) != SSH_OK) {
        fail(session, what);
    }
}

static void split(const char *text, char *host, size_t size, int *port)
{
    const char *colon = strrchr(text, ':');
    if (colon == NULL) {
        fail(NULL, "an address needs a port");
    }
    snprintf(host, size, "%.*s", (int)(colon - text), text);
    *port = atoi(colon + 1);
}

static ssh_session connect_session(void)
{
    ssh_session session = ssh_new();
    char host[256];
    int port, no = 0;
    unsigned int number;

    split(addr, host, sizeof(host), &port);
    number = (unsigned int)port;
    option(session, SSH_OPTIONS_PROCESS_CONFIG, &no, "config");
    option(session, SSH_OPTIONS_HOST, host, "host");
    option(session, SSH_OPTIONS_PORT, &number, "port");
    option(session, SSH_OPTIONS_USER, user, "user");
    option(session, SSH_OPTIONS_SSH_DIR, "/nonexistent", "ssh dir");
    option(session, SSH_OPTIONS_KNOWNHOSTS, "/dev/null", "known hosts");
    option(session, SSH_OPTIONS_GLOBAL_KNOWNHOSTS, "/dev/null", "global known hosts");
    if (kex != NULL) {
        option(session, SSH_OPTIONS_KEY_EXCHANGE, kex, "kex");
    }
    if (host_alg != NULL) {
        option(session, SSH_OPTIONS_HOSTKEYS, host_alg, "hostkeyalg");
    }
    if (cipher != NULL) {
        option(session, SSH_OPTIONS_CIPHERS_C_S, cipher, "cipher");
        option(session, SSH_OPTIONS_CIPHERS_S_C, cipher, "cipher");
    }
    if (mac != NULL) {
        option(session, SSH_OPTIONS_HMAC_C_S, mac, "mac");
        option(session, SSH_OPTIONS_HMAC_S_C, mac, "mac");
    }
    if (compress_on) {
        option(session, SSH_OPTIONS_COMPRESSION, "yes", "compression");
    }
    if (rekey != 0) {
        uint64_t bytes = rekey;
        option(session, SSH_OPTIONS_REKEY_DATA, &bytes, "rekey");
    }
    if (ssh_connect(session) != SSH_OK) {
        fail(session, "connect");
    }

    ssh_key server = NULL;
    unsigned char *hash = NULL;
    size_t length = 0;
    if (ssh_get_server_publickey(session, &server) != SSH_OK
        || ssh_get_publickey_hash(server, SSH_PUBLICKEY_HASH_SHA256, &hash, &length) != 0) {
        fail(session, "host key");
    }
    char *fingerprint = ssh_get_fingerprint_hash(SSH_PUBLICKEY_HASH_SHA256, hash, length);
    if (fingerprint == NULL || strcmp(fingerprint, host_key) != 0) {
        fprintf(stderr, "libssh driver: host key is %s\n", fingerprint);
        exit(255);
    }

    int result;
    if (strcmp(auth, "password") == 0) {
        result = ssh_userauth_password(session, NULL, password);
    } else if (strcmp(auth, "keyboard-interactive") == 0) {
        result = ssh_userauth_kbdint(session, NULL, NULL);
        while (result == SSH_AUTH_INFO) {
            for (int i = 0; i < ssh_userauth_kbdint_getnprompts(session); i++) {
                ssh_userauth_kbdint_setanswer(session, (unsigned int)i, password);
            }
            result = ssh_userauth_kbdint(session, NULL, NULL);
        }
    } else {
        ssh_key key = NULL;
        if (ssh_pki_import_privkey_file(key_file, NULL, NULL, NULL, &key) != SSH_OK) {
            fail(session, "key file");
        }
        if (cert_file != NULL) {
            ssh_key cert = NULL;
            if (ssh_pki_import_cert_file(cert_file, &cert) != SSH_OK || ssh_pki_copy_cert_to_privkey(cert, key) != SSH_OK) {
                fail(session, "certificate");
            }
        }
        result = ssh_userauth_publickey(session, NULL, key);
    }
    if (result != SSH_AUTH_SUCCESS) {
        fail(session, "authentication");
    }
    return session;
}

static void put(int fd, const char *data, int length)
{
    while (length > 0) {
        ssize_t written = write(fd, data, (size_t)length);
        if (written <= 0) {
            exit(255);
        }
        data += written;
        length -= (int)written;
    }
}

/* Takes what has arrived; returns 0 when there was nothing. */
static int drain(ssh_channel channel)
{
    char buffer[32768];
    int moved = 0;
    for (int is_stderr = 0; is_stderr < 2; is_stderr++) {
        int got;
        while ((got = ssh_channel_read_nonblocking(channel, buffer, sizeof(buffer), is_stderr)) > 0) {
            put(is_stderr ? 2 : 1, buffer, got);
            moved = 1;
        }
    }
    return moved;
}

static int run_session(ssh_session session, const char *operation, const char *argument)
{
    ssh_channel channel = ssh_channel_new(session);
    if (channel == NULL || ssh_channel_open_session(channel) != SSH_OK) {
        fail(session, "session");
    }
    int result = SSH_ERROR;
    if (strcmp(operation, "exec") == 0) {
        result = ssh_channel_request_exec(channel, argument);
    } else if (strcmp(operation, "shell") == 0) {
        result = ssh_channel_request_pty(channel);
        if (result == SSH_OK) {
            result = ssh_channel_request_shell(channel);
        }
    } else if (strcmp(operation, "subsystem") == 0) {
        result = ssh_channel_request_subsystem(channel, argument);
    }
    if (result != SSH_OK) {
        fail(session, operation);
    }

    char buffer[32768];
    ssize_t got;
    while ((got = read(0, buffer, sizeof(buffer))) > 0) {
        if (ssh_channel_write(channel, buffer, (uint32_t)got) != got) {
            fail(session, "write");
        }
        drain(channel);
    }
    ssh_channel_send_eof(channel);
    while (!ssh_channel_is_eof(channel) && !ssh_channel_is_closed(channel)) {
        if (!drain(channel) && ssh_channel_poll_timeout(channel, 100, 0) == SSH_ERROR) {
            break;
        }
    }
    drain(channel);

    uint32_t code = 255;
    char *signal_name = NULL;
    int core = 0;
    if (ssh_channel_get_exit_state(channel, &code, &signal_name, &core) != SSH_OK) {
        code = 255;
    }
    if (strcmp(operation, "subsystem") == 0 && code == (uint32_t)-1) {
        code = 0;
    }
    return (int)code;
}

static int listen_loopback(const char *text, int *port)
{
    char host[256];
    struct sockaddr_in at = { 0 };
    socklen_t size = sizeof(at);
    int fd = socket(AF_INET, SOCK_STREAM, 0);

    split(text, host, sizeof(host), port);
    at.sin_family = AF_INET;
    at.sin_port = htons((uint16_t)*port);
    at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (fd < 0 || bind(fd, (struct sockaddr *)&at, sizeof(at)) != 0 || listen(fd, 8) != 0
        || getsockname(fd, (struct sockaddr *)&at, &size) != 0) {
        fail(NULL, "listen");
    }
    *port = ntohs(at.sin_port);
    return fd;
}

static int dial(const char *text)
{
    char host[256];
    int port;
    struct sockaddr_in at = { 0 };
    int fd = socket(AF_INET, SOCK_STREAM, 0);

    split(text, host, sizeof(host), &port);
    at.sin_family = AF_INET;
    at.sin_port = htons((uint16_t)port);
    if (fd < 0 || inet_pton(AF_INET, host, &at.sin_addr) != 1 || connect(fd, (struct sockaddr *)&at, sizeof(at)) != 0) {
        fail(NULL, "dial");
    }
    return fd;
}

/* One forwarded connection, until it ends or standard input does. */
static void relay(ssh_channel channel, int fd)
{
    char buffer[32768];
    int reading = 1;
    for (;;) {
        struct pollfd wait[2] = { { .fd = 0, .events = POLLIN }, { .fd = reading ? fd : -1, .events = POLLIN } };
        poll(wait, 2, 10);
        if (wait[0].revents != 0 && read(0, buffer, sizeof(buffer)) <= 0) {
            exit(0);
        }
        if (wait[1].revents != 0) {
            ssize_t got = read(fd, buffer, sizeof(buffer));
            if (got <= 0) {
                ssh_channel_send_eof(channel);
                reading = 0;
            } else if (ssh_channel_write(channel, buffer, (uint32_t)got) != got) {
                return;
            }
        }
        int got;
        while ((got = ssh_channel_read_nonblocking(channel, buffer, sizeof(buffer), 0)) > 0) {
            put(fd, buffer, got);
        }
        if (got == SSH_ERROR || got == SSH_EOF || ssh_channel_is_eof(channel)) {
            return;
        }
    }
}

static void until_input_ends(void)
{
    char buffer[256];
    while (read(0, buffer, sizeof(buffer)) > 0) {
    }
}

static void forward(ssh_session session, const char *operation, const char *first, const char *second)
{
    if (strcmp(operation, "remote") == 0) {
        char host[256];
        int port, bound = 0;
        split(first, host, sizeof(host), &port);
        if (ssh_channel_listen_forward(session, host, port, &bound) != SSH_OK) {
            fail(session, "listen forward");
        }
        printf("ready %s:%d\n", host, port != 0 ? port : bound);
        fflush(stdout);
        for (;;) {
            struct pollfd wait = { .fd = 0, .events = POLLIN };
            char buffer[256];
            if (poll(&wait, 1, 0) > 0 && read(0, buffer, sizeof(buffer)) <= 0) {
                return;
            }
            int to = 0;
            ssh_channel channel = ssh_channel_open_forward_port(session, 100, &to, NULL, NULL);
            if (channel != NULL) {
                int fd = dial(second);
                relay(channel, fd);
                close(fd);
                until_input_ends();
                return;
            }
        }
    }

    int port;
    int listener = listen_loopback(first, &port);
    printf("ready 127.0.0.1:%d\n", port);
    fflush(stdout);
    struct pollfd wait[2] = { { .fd = 0, .events = POLLIN }, { .fd = listener, .events = POLLIN } };
    if (poll(wait, 2, -1) <= 0 || wait[1].revents == 0) {
        return;
    }
    int fd = accept(listener, NULL, NULL);
    ssh_channel channel = ssh_channel_new(session);
    int result;
    if (strcmp(operation, "unix-local") == 0) {
        result = ssh_channel_open_forward_unix(channel, second, "127.0.0.1", 0);
    } else {
        char host[256];
        int to;
        split(second, host, sizeof(host), &to);
        result = ssh_channel_open_forward(channel, host, to, "127.0.0.1", port);
    }
    if (result != SSH_OK) {
        fail(session, "open forward");
    }
    relay(channel, fd);
    close(fd);
    until_input_ends();
}

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    if (argc > 1 && strcmp(argv[1], "version") == 0) {
        printf("libssh %s\n", ssh_version(0));
        return 0;
    }

    int next = 2;
    while (next < argc && argv[next][0] == '-') {
        const char *name = argv[next];
        if (strcmp(name, "-compress") == 0) {
            compress_on = 1;
            next++;
            continue;
        }
        if (next + 1 >= argc) {
            fail(NULL, "a flag needs a value");
        }
        const char *value = argv[next + 1];
        next += 2;
        if (strcmp(name, "-addr") == 0) addr = value;
        else if (strcmp(name, "-user") == 0) user = value;
        else if (strcmp(name, "-key") == 0) key_file = value;
        else if (strcmp(name, "-cert") == 0) cert_file = value;
        else if (strcmp(name, "-password") == 0) password = value;
        else if (strcmp(name, "-auth") == 0) auth = value;
        else if (strcmp(name, "-hostkey") == 0) host_key = value;
        else if (strcmp(name, "-kex") == 0) kex = value;
        else if (strcmp(name, "-cipher") == 0) cipher = value;
        else if (strcmp(name, "-mac") == 0) mac = value;
        else if (strcmp(name, "-hostkeyalg") == 0) host_alg = value;
        else if (strcmp(name, "-rekey") == 0) rekey = strtoull(value, NULL, 10);
        else fail(NULL, "unsupported flag");
    }
    if (next >= argc || addr == NULL || user == NULL || host_key == NULL) {
        fail(NULL, "usage");
    }

    ssh_session session = connect_session();
    const char *operation = argv[next];
    const char *first = next + 1 < argc ? argv[next + 1] : NULL;
    const char *second = next + 2 < argc ? argv[next + 2] : NULL;
    int status = 0;
    if (strcmp(operation, "local") == 0 || strcmp(operation, "unix-local") == 0 || strcmp(operation, "remote") == 0) {
        forward(session, operation, first, second);
    } else {
        status = run_session(session, operation, first);
    }
    ssh_disconnect(session);
    ssh_free(session);
    return status;
}
