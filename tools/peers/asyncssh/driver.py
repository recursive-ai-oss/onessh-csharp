"""An SSH client and server over asyncssh, written for this project from the package's published API documentation, so that the
interoperability driver can use that library as a peer. The command line is shared with the other drivers here (see ../go).

Exit status: the remote command's, 3 when this library lacks something that was asked for, 255 on any other failure.
"""

import argparse
import asyncio
import linecache
import logging
import sys

import asyncssh

# Tracebacks and warnings name files and lines but quote none: what is logged here gets published, and the library's source
# must not be in it.
linecache.updatecache = lambda *args, **kwargs: []
linecache.clearcache()


def arguments():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["client", "server", "version"])
    for name in ("addr", "user", "key", "cert", "password", "hostkey", "hostca", "userca", "authorized", "jump", "jumphostkey", "agent"):
        parser.add_argument("-" + name)
    parser.add_argument("-listen", default="127.0.0.1:0")
    parser.add_argument("-auth", default="publickey")
    parser.add_argument("-rekey", type=int, default=0)
    parser.add_argument("-compress", action="store_true")
    parser.add_argument("-x11", action="store_true")
    for name in ("kex", "cipher", "mac", "hostkeyalg", "hostkey-file"):
        parser.add_argument("-" + name, action="append", default=[])
    parser.add_argument("operation", nargs="*")
    return parser.parse_args()


def algorithms(args):
    chosen = {}
    if args.kex:
        chosen["kex_algs"] = args.kex
    if args.cipher:
        chosen["encryption_algs"] = args.cipher
    if args.mac:
        chosen["mac_algs"] = args.mac
    if args.compress:
        chosen["compression_algs"] = ["zlib@openssh.com"]
    if args.rekey:
        chosen["rekey_bytes"] = args.rekey
    return chosen


def address(text):
    host, _, port = text.rpartition(":")
    return host, int(port)


class Pinned(asyncssh.SSHClient):
    def __init__(self, fingerprint):
        self.fingerprint = fingerprint

    def validate_host_public_key(self, host, addr, port, key):
        return key.get_fingerprint() == self.fingerprint


def options(args, fingerprint):
    chosen = dict(algorithms(args), username=args.user, config=None, client_factory=lambda: Pinned(fingerprint))
    if args.hostkeyalg:
        chosen["server_host_key_algs"] = args.hostkeyalg
    # An empty trust list, so that the key reaches validate_host_public_key; a certificate authority is listed here.
    trusted_ca = [asyncssh.read_public_key(args.hostca)] if args.hostca else []
    chosen["known_hosts"] = ([], trusted_ca, [])
    chosen["agent_path"] = args.agent
    chosen["client_keys"] = None
    if args.agent:
        chosen["agent_forwarding"] = True
    if args.auth == "publickey":
        key = asyncssh.read_private_key(args.key)
        chosen["client_keys"] = [(key, asyncssh.read_certificate(args.cert))] if args.cert else [key]
        chosen["preferred_auth"] = "publickey"
    elif args.auth == "agent":
        # The library's own loading of keys, from the agent at agent_path.
        del chosen["client_keys"]
        chosen["preferred_auth"] = "publickey"
    else:
        chosen["password"] = args.password
        chosen["preferred_auth"] = args.auth
    return chosen


async def standard_input():
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader()
    await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), sys.stdin)
    return reader


async def wait_for_end(listener, text):
    print("ready", text, flush=True)
    await (await standard_input()).read()
    listener.close()


async def client(args):
    host, port = address(args.addr)
    tunnel = None
    if args.jump:
        jump_host, jump_port = address(args.jump)
        tunnel = await asyncssh.connect(jump_host, jump_port, **options(args, args.jumphostkey))
    async with asyncssh.connect(host, port, tunnel=tunnel or (), **options(args, args.hostkey)) as connection:
        operation, rest = args.operation[0], args.operation[1:]
        if operation in ("local", "unix-local", "dynamic"):
            listen_host, listen_port = address(rest[0])
            if operation == "local":
                to_host, to_port = address(rest[1])
                listener = await connection.forward_local_port(listen_host, listen_port, to_host, to_port)
            elif operation == "unix-local":
                listener = await connection.forward_local_port_to_path(listen_host, listen_port, rest[1])
            else:
                listener = await connection.forward_socks(listen_host, listen_port)
            await wait_for_end(listener, rest[0])
        elif operation == "remote":
            bind_host, bind_port = address(rest[0])
            to_host, to_port = address(rest[1])
            listener = await connection.forward_remote_port(bind_host, bind_port, to_host, to_port)
            await wait_for_end(listener, "%s:%d" % (bind_host, listener.get_port()))
        elif operation == "unix-remote":
            to_host, to_port = address(rest[1])
            listener = await connection.forward_remote_path_to_port(rest[0], to_host, to_port)
            await wait_for_end(listener, rest[0])
        elif operation in ("upload", "download"):
            if operation == "upload":
                await asyncssh.scp(rest[0], (connection, rest[1]))
            else:
                await asyncssh.scp((connection, rest[0]), rest[1])
        else:
            extra = {"encoding": None}
            if operation == "shell":
                extra["term_type"] = "xterm"
            elif operation == "subsystem":
                extra["subsystem"] = rest[0]
            if args.x11:
                extra["x11_forwarding"] = True
            command = rest[0] if operation == "exec" else None
            process = await connection.create_process(command, **extra)
            data = await (await standard_input()).read()
            if data:
                process.stdin.write(data)
            process.stdin.write_eof()
            output, errors = await process.communicate()
            sys.stdout.buffer.write(output)
            sys.stderr.buffer.write(errors)
            sys.stdout.flush()
            status = process.exit_status
            sys.exit(status if status is not None and status >= 0 else (0 if operation == "subsystem" else 255))


class Server(asyncssh.SSHServer):
    def __init__(self, args):
        self.args = args
        self.connection = None

    def connection_made(self, connection):
        self.connection = connection

    def begin_auth(self, username):
        return True

    def password_auth_supported(self):
        return bool(self.args.password)

    def validate_password(self, username, password):
        return password == self.args.password

    def kbdint_auth_supported(self):
        return bool(self.args.password)

    def get_kbdint_challenge(self, username, lang, submethods):
        return "", "", "", [("Password: ", False)]

    def validate_kbdint_response(self, username, responses):
        return list(responses) == [self.args.password]

    def connection_requested(self, dest_host, dest_port, orig_host, orig_port):
        return True

    def server_requested(self, listen_host, listen_port):
        return True

    def unix_connection_requested(self, dest_path):
        return True

    def unix_server_requested(self, listen_path):
        return True


async def run_command(process):
    name = process.subsystem
    command = "cat" if name == "echo" else process.command
    if name not in (None, "echo"):
        process.exit(127)
        return
    environment = dict(process.env)
    agent = process.channel.get_agent_path() if hasattr(process.channel, "get_agent_path") else None
    if agent:
        environment["SSH_AUTH_SOCK"] = agent
    display = process.channel.get_x11_display()
    if display:
        environment["DISPLAY"] = display
    import os

    child = await asyncio.create_subprocess_exec(
        "/bin/sh", *(["-c", command] if command is not None else []), env=dict(os.environ, **environment),
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    # Pumped here: redirect() in asyncssh 2.25.0 fails with "read() called while another coroutine is already waiting" when
    # writing pauses, as it does during a key exchange.
    async def pump(source, target):
        while data := await source.read(65536):
            target.write(data)
            await target.drain()

    async def feed():
        await pump(process.stdin, child.stdin)
        child.stdin.close()

    feeding = asyncio.create_task(feed())
    await asyncio.gather(pump(child.stdout, process.stdout), pump(child.stderr, process.stderr))
    status = await child.wait()
    feeding.cancel()
    process.exit(status)


async def server(args):
    # The log of a server goes to standard error, where the interoperability driver reads why a row failed.
    logging.basicConfig(level=logging.DEBUG)
    asyncssh.set_debug_level(1)
    host, port = address(args.listen)
    chosen = algorithms(args)
    host_keys = []
    for path in getattr(args, "hostkey_file"):
        host_keys.append(path)
    if args.userca:
        authority = asyncssh.read_public_key(args.userca).export_public_key().decode()
        with open(args.authorized, "a", encoding="ascii") as authorized:
            authorized.write("cert-authority " + authority)
    acceptor = await asyncssh.listen(
        host, port, server_factory=lambda: Server(args), server_host_keys=host_keys, authorized_client_keys=args.authorized,
        process_factory=run_command, encoding=None, allow_scp=True, agent_forwarding=True, x11_forwarding=True, line_editor=False, config=None, **chosen)
    print("listening", acceptor.get_port(), flush=True)
    await (await standard_input()).read()
    acceptor.close()


def main():
    args = arguments()
    if args.mode == "version":
        print("asyncssh", asyncssh.__version__, "Python", sys.version.split()[0])
        return
    try:
        asyncio.run(client(args) if args.mode == "client" else server(args))
    except (asyncssh.Error, OSError, ValueError) as error:
        print("asyncssh driver:", type(error).__name__, error, file=sys.stderr)
        sys.exit(3 if isinstance(error, ValueError) and "algorithm" in str(error).lower() else 255)


main()
