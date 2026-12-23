#!/usr/bin/env python3
"""Writes testdata/ssh-config/*.txt: configuration files and what "ssh -G" reports for them.

Usage: tools/make-ssh-config-corpus.py /path/to/openssh-prefix

The prefix holds bin/ssh of the release under test (built from its tarball; only run here). Each case runs in a bubblewrap
sandbox with a fixed user (tester, id 1000), home (/fixture/home), host name (box.example.test) and loopback-only network, so
the output does not depend on the machine. The release build here has no GSSAPI, so ssh
reports nothing for its two keywords. Lines that equal those of the "defaults" case are left out of the other cases.
"""

import os
import shlex
import subprocess
import sys
import tempfile

HOME = "/fixture/home"

# Keywords whose resolved value the library reports.
APPLIED = """host hostname port addressfamily batchmode bindaddress bindinterface casignaturealgorithms certificatefile
ciphers clearallforwardings compression connectionattempts connecttimeout dynamicforward exitonforwardfailure forwardagent
forwardx11 forwardx11timeout forwardx11trusted gatewayports globalknownhostsfile hashknownhosts hostbasedacceptedalgorithms hostbasedauthentication hostkeyalgorithms hostkeyalias
identitiesonly identityagent identityfile kbdinteractiveauthentication kexalgorithms localforward macs
numberofpasswordprompts passwordauthentication permitremoteopen pkcs11provider preferredauthentications proxycommand proxyjump
pubkeyacceptedalgorithms pubkeyauthentication rekeylimit remotecommand remoteforward requesttty securitykeyprovider sendenv canonicaldomains canonicalizefallbacklocal canonicalizehostname canonicalizemaxdots
canonicalizepermittedcnames channeltimeout checkhostip forkafterauthentication knownhostscommand localcommand permitlocalcommand
serveralivecountmax serveraliveinterval sessiontype setenv stdinnull streamlocalbindmask streamlocalbindunlink
stricthostkeychecking tag tcpkeepalive updatehostkeys user userknownhostsfile xauthlocation""".split()


def case(user="", args="h1", system="", files=None, hosts=None):
    return {"user": user, "args": args, "system": system, "files": files or {}, "hosts": hosts}


# The names CanonicalizeHostname finds. The first name of a line is the one reported for the others, as a CNAME's target is.
# A lookup of an absolute name matches only what is written with its dot.
HOSTS = """127.0.0.1 localhost
127.0.0.2 real.example.test alias.corp.test. real.example.test.
127.0.0.3 box.corp.test box.corp.test.
127.0.0.4 web web.
127.0.0.5 web.corp.test web.corp.test.
127.0.0.6 a.b.corp.test a.b.corp.test.
127.0.0.7 two.other.test two.other.test. two
127.0.0.8 Mixed.Example.Test mix.corp.test. mix.corp.test
127.0.0.9 real.example.test full.corp.test
"""

CANONICAL = ("CanonicalizeHostname yes\nCanonicalDomains corp.test other.test\nMatch canonical\n SendEnv CANON\n"
             "Match final\n SendEnv FINAL\nHost *.corp.test\n SendEnv CORP\nHost box\n SendEnv ORIG\nHost nick\n HostName box\n"
             "Match originalhost box\n SendEnv OBOX\n")


def canonical(args, before=""):
    return case(before + CANONICAL, args, hosts=HOSTS)


CASES = {
    "defaults": case(),
    "syntax-equals-and-quotes": case('Port=2222\n  User =  "a b"  # comment\n"HostName" \'x y\'z\n'),
    "syntax-escapes": case('User a\\ b\\\\c\\"d#e\nSetEnv A="x \\"y\\"" B=a\\ b\n'),
    "syntax-crlf-and-case": case("HOST h1\r\n\tpOrT\t2200\r\n"),
    "first-value-wins": case("Port 1\nPort 2\nHost h1\n User a\nHost *\n User b\n Port 3\n"),
    "host-patterns": case("Host h2 h? !zz\n Port 4\nHost h*,!h1\n User no\nHost !h1 *\n BatchMode yes\n"),
    "host-is-case-sensitive": case("Host H1\n Port 5\nHost h1\n User u\n", "H1"),
    "hostname-token-and-match-host": case("Hostname %h.Example.TEST\nMatch host h1.example.test\n User m\n"),
    "hostname-ipv4": case("Hostname 010.0.0.1\n"),
    "hostname-ipv6": case("Hostname FE80::A\n"),
    "destination-overrides": case("User cfg\nPort 7\nMatch user cli exec \"test %p = 9\"\n HashKnownHosts yes\n", "-p 9 cli@h1"),
    "match-user-localuser": case("Match user tester localuser t*\n Port 8\nMatch user TESTER\n BatchMode yes\n"),
    "match-host-originalhost": case("Match host H1\n Port 5\nMatch originalhost H1\n BatchMode yes\nMatch !host h1\n User no\n"),
    "match-negation-and-all": case("Match !all\n Port 1\nMatch !user nobody\n Port 2\nMatch all\n User a\n"),
    "match-criteria-with-equals": case('Match host=h1 user=tester exec="true"\n Port 6\n'),
    "match-exec": case('Match exec "false"\n Port 1\nMatch !exec "false"\n User e\nMatch exec "test %h = h1 -a %n = h1 -a %r = e"\n Port 2\n'),
    "match-tagged": case("Tag Foo\nMatch tagged Foo\n Port 5\nMatch tagged foo\n User no\n"),
    "match-tag-argument": case('Tag file\nMatch tagged cli*\n Port 5\nMatch tagged ""\n User no\n', "-P cli1 h1"),
    "match-command": case('Match command "ls*" sessiontype exec\n Port 5\nMatch command ""\n User no\n', "h1 ls -l"),
    "match-shell": case('Match sessiontype shell command ""\n Port 5\n'),
    "match-subsystem": case("Match sessiontype subsystem command sftp\n Port 5\n", "-s h1 sftp"),
    "match-version": case("Match version OpenSSH_10.*\n Port 5\nMatch version OpenSSH_9*\n User no\n"),
    "match-localnetwork": case("Match localnetwork 10.0.0.0/8,127.0.0.0/8\n Port 5\nMatch localnetwork 192.0.2.0/24\n User no\n"),
    "match-final": case("Hostname real\nHost h1\n SendEnv ONE\nHost real\n SendEnv TWO\nMatch final host real\n Port 5\nSendEnv ALL\n"),
    "match-canonical-needs-final": case("Match canonical\n Port 5\nMatch !final\n User nf\n"),
    "match-final-in-unused-include": case("Host zz\n Include f\nHost *\n SendEnv S\n", files={".ssh/f": "Match final\n"}),
    "include-relative-and-glob": case("Include d/*.conf nothing/* d\nInclude ~/.ssh/x\nInclude %d/.ssh/y ${FOO}\n", files={
        ".ssh/d/b.conf": "User b\nPort 2\n", ".ssh/d/a.conf": "User a\n", ".ssh/d/.h.conf": "BatchMode yes\n",
        ".ssh/x": "HashKnownHosts yes\n", ".ssh/y": "IdentitiesOnly yes\n", ".ssh/bar": "Compression yes\n"}),
    "include-brackets": case("Include d/[ab]?.conf\nInclude d/[!ab]1.conf\n", files={
        ".ssh/d/a1.conf": "Port 1\n", ".ssh/d/b1.conf": "User b\n", ".ssh/d/c1.conf": "BatchMode yes\n"}),
    "include-conditional": case("Host zz\n Include f\nHost h1\n Include g\n User after\n", files={
        ".ssh/f": "Port 1\nHost h1\n Port 2\nMatch all\n Port 3\n", ".ssh/g": "Host zz\n Port 4\n"}),
    "include-context-restored": case("Host h1\n Include f\n Port 7\n", files={".ssh/f": "User i\nHost zz\n"}),
    "system-after-user": case("Host zz\n", system="Port 31\nUser sys\nSendEnv LANG LC_*\nHashKnownHosts yes\nInclude more\nInclude ${HOME}/.ssh/x\n",
                              files={".ssh/x": "BatchMode yes\n", "etc:more": "IdentitiesOnly yes\n"}),
    "user-wins-over-system": case("Port 32\nSendEnv A\n", system="Port 31\nSendEnv B\nStrictHostKeyChecking yes\n"),
    "ignore-unknown": case("IgnoreUnknown Bog*,UseKeychain\nBogus yes\nUseKeychain yes\nHost zz\n Port 1\n"),
    "obsolete-and-aliases": case("Protocol 1\nCipher foo\nUseRoaming yes\nKeepAlive no\nChallengeResponseAuthentication no\n"
                                 "DSAAuthentication no\nSmartcardDevice /x\nIdentityFile2 /y\nPubkeyAcceptedKeyTypes ssh-ed25519\n"),
    "flags-yes": case("".join(f"{k} yes\n" for k in """BatchMode ExitOnForwardFailure ForwardAgent ForwardX11 ForwardX11Trusted
        GatewayPorts HashKnownHosts HostbasedAuthentication IdentitiesOnly StdinNull
        StreamLocalBindUnlink Compression""".split())),
    "flags-true-false": case("".join(f"{k} false\n" for k in """KbdInteractiveAuthentication PasswordAuthentication
        PubkeyAuthentication TCPKeepAlive RequestTTY UpdateHostKeys""".split()) + "BatchMode true\nIdentitiesOnly TRUE\n"),
    "choices-1": case("StrictHostKeyChecking accept-new\nUpdateHostKeys ask\nRequestTTY force\nSessionType none\n"
                      "PubkeyAuthentication unbound\nAddressFamily inet6\nTCPKeepAlive all\n"),
    "choices-2": case("StrictHostKeyChecking off\nPubkeyAuthentication host-bound\nSessionType subsystem\nAddressFamily INET\n"
                      "PreferredAuthentications password,publickey\n"),
    "numbers-and-times": case("ConnectTimeout 1m30s\nServerAliveInterval 1h\nServerAliveCountMax 0\nConnectionAttempts 4\n"
                              "NumberOfPasswordPrompts 1\nForwardX11Timeout 1w1d\nRekeyLimit 1G 1h\nStreamLocalBindMask 0022\n"),
    "rekey-default-bytes": case("RekeyLimit default 600\n"),
    "strings": case("HostKeyAlias Alias.Example\nBindAddress 192.0.2.1\nBindInterface lo\nPKCS11Provider /lib/x.so\n"
                    "SecurityKeyProvider internal\nXAuthLocation /opt/xauth\nTag %h\nPermitRemoteOpen a:1 [::1]:* h:2\n"),
    "identity-files": case("IdentityFile ~/a_%h\nIdentityFile b\nIdentityFile ~/a_%h\nCertificateFile c%r\nCertificateFile c%r\n"
                           "Host *\n IdentityFile ${FOO}/d\n"),
    "identity-none": case("IdentityFile none\n"),
    "known-hosts-files": case("UserKnownHostsFile ~/k_%h %d/k2 ${HOME}/k_%r_%p ~alice/k %% $X\nGlobalKnownHostsFile /g ~/g %h\n"),
    "known-hosts-none": case("UserKnownHostsFile none\nUser u\n"),
    "tokens": case("Hostname Real.Example\nHostKeyAlias Alias\nPort 2\nUser rr\nProxyJump j.example\n"
                   "RemoteCommand C=%C d=%d h=%h i=%i j=%j k=%k L=%L l=%l n=%n p=%p r=%r u=%u %% ~ ${FOO}\n", "Ab.Example"),
    "user-tokens": case("User %u-%h-%k-%n-%p-%i-${FOO}\nMatch user %u-*\n Port 5\nHostname real\n", "H1"),
    "identity-agent": case("IdentityAgent ~/s_%h\nForwardAgent ${HOME}/a\n"),
    "identity-agent-variable": case("IdentityAgent $X\nForwardAgent $SSH_AUTH_SOCK\n"),
    "environment": case("SendEnv A B*\nSendEnv C -B*\nSendEnv A\nSetEnv A=%h${FOO}%% A=2 B=\nSetEnv D=4\n"),
    "send-env-remove-all": case("SendEnv A B\nSendEnv -*\nSendEnv C\n"),
    "forwards": case("LocalForward 8080 web:80\nLocalForward 127.0.0.1:8081 [::1]:81\nLocalForward [::]:8082 h:80\n"
                     "LocalForward 8080 web:80\nLocalForward *:1 %h:2\nRemoteForward 0 h:1\nRemoteForward 9000\n"
                     "RemoteForward [1.2.3.4]:9001 h:2\nDynamicForward 1080\nDynamicForward [::1]:1081\nDynamicForward 1080\n"
                     "DynamicForward localhost:1082\n"),
    "socket-forwards": case("LocalForward /tmp/%h.sock /var/run/x\nRemoteForward ${HOME}/r /tmp/%r\n"),
    "clear-forwards": case("LocalForward 1 a:2\nRemoteForward 3\nDynamicForward 4\nClearAllForwardings yes\n"),
    "proxy-command": case('ProxyCommand=nc  "%h"  %p # x\nProxyJump j1\n'),
    "proxy-jump-wins": case("ProxyJump u@a:2,b,[::1]:3\nProxyCommand nc %h %p\n"),
    "proxy-jump-uri": case("ProxyJump ssh://u@a:2\n"),
    "proxy-command-none": case("ProxyCommand none\nProxyJump j1\n"),
    "proxy-jump-none": case("ProxyJump none\nProxyJump j1\nProxyCommand nc x 1\n"),
    "ciphers-list": case("Ciphers aes128-ctr,aes256-gcm@openssh.com,aes128-ctr,\n"),
    "ciphers-append": case("Ciphers +aes128-ctr,3des-cbc\n"),
    "ciphers-remove": case("Ciphers -!aes128-gcm@openssh.com,aes*\n"),
    "ciphers-front": case("Ciphers ^aes256-ctr,3des-cbc\n"),
    "macs-append": case("MACs +hmac-md5\nKexAlgorithms -diffie*,ecdh*\n"),
    "macs-list": case("MACs hmac-sha2-512,hmac-sha1\nKexAlgorithms curve25519-sha256\n"),
    "kex-front": case("KexAlgorithms ^ecdh-sha2-nistp256\nHostKeyAlgorithms +ssh-rsa\n"),
    "host-key-patterns": case("HostKeyAlgorithms ssh-rsa*\nPubkeyAcceptedAlgorithms *ed25519*\nCASignatureAlgorithms rsa*\n"
                              "HostbasedAcceptedAlgorithms -*cert*\n"),
    "signature-lists": case("HostKeyAlgorithms -ecdsa*,sk-*,webauthn*\nCASignatureAlgorithms +ssh-rsa\n"
                            "PubkeyAcceptedAlgorithms ^rsa-sha2-256\n"),
    "canonicalize-suffix": canonical("box"),
    "canonicalize-second-domain": canonical("two"),
    "canonicalize-not-found": canonical("nothing"),
    "canonicalize-full-name": canonical("box.corp.test"),
    "canonicalize-upper-case": canonical("BOX"),
    "canonicalize-configured-hostname": canonical("nick"),
    "canonicalize-one-dot": canonical("a.b"),
    "canonicalize-trailing-dot": canonical("box.corp.test."),
    "canonicalize-address": canonical("127.0.0.1"),
    "canonicalize-max-dots": canonical("a.b", "CanonicalizeMaxDots 0\n"),
    "canonicalize-proxy-command": canonical("box", "ProxyCommand true\n"),
    "canonicalize-proxy-jump": canonical("box", "ProxyJump j1\n"),
    "canonicalize-proxy-none": canonical("box", "ProxyJump none\n"),
    "canonicalize-always": canonical("box", "ProxyCommand true\nCanonicalizeHostname always\n"),
    "canonicalize-without-domains": case("CanonicalizeHostname yes\nMatch canonical\n SendEnv CANON\n", "web", hosts=HOSTS),
    "canonicalize-cname": canonical("alias", "CanonicalizePermittedCNAMEs *.zz:* *.corp.test:*.zz,*.example.test\n"),
    "canonicalize-cname-not-permitted": canonical("alias", "CanonicalizePermittedCNAMEs *.other.test:*.example.test\n"),
    "canonicalize-cname-negated": canonical("alias", "CanonicalizePermittedCNAMEs !alias.*,*:*\n"),
    "canonicalize-cname-case": canonical("mix", "CanonicalizePermittedCNAMEs *.CORP.test:*\n"),
    "canonicalize-cname-target-case": canonical("mix", "CanonicalizePermittedCNAMEs *:*.example.test\n"),
    "canonicalize-cname-fallback": canonical("two", "CanonicalizePermittedCNAMEs *:*\nCanonicalDomains corp.test\n"),
    "canonicalize-cname-many-dots": canonical("full.corp.test", "CanonicalizePermittedCNAMEs *:*\n"),
    "canonicalize-off": case("CanonicalizeHostname no\nCanonicalDomains corp.test\nCanonicalizeFallbackLocal no\n"
                             "CanonicalizeMaxDots 3\nCanonicalizePermittedCNAMEs a:b c:d\n", "web", hosts=HOSTS),
    "session-and-local": case("SessionType none\nStdinNull yes\nForkAfterAuthentication yes\nPermitLocalCommand yes\n"
                              "LocalCommand echo %h %p %r %n %T ${FOO} # x\nCheckHostIP yes\n"
                              "KnownHostsCommand /bin/k %H \"a b\" %f # y\nChannelTimeout session=1m x11-connection=2 global=0\n"),
    "none-values": case("LocalCommand none\nKnownHostsCommand none\nChannelTimeout none\n"),
}


def run(prefix, spec):
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as temp:
        home, etc = os.path.join(temp, "home"), os.path.join(temp, "etc")
        os.makedirs(os.path.join(home, ".ssh"))
        os.makedirs(etc)
        files = {".ssh/config": spec["user"], **spec["files"]}
        for name, text in {**files, "etc:ssh_config": spec["system"]}.items():
            path = os.path.join(etc, name[4:]) if name.startswith("etc:") else os.path.join(home, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", newline="") as file:
                file.write(text)
            os.chmod(path, 0o600)
        with open(os.path.join(temp, "passwd"), "w") as file:
            file.write(f"tester:x:1000:1000::{HOME}:/bin/sh\nalice:x:4242:4242::/fixture/alice:/bin/sh\n")
        with open(os.path.join(temp, "group"), "w") as file:
            file.write("tester:x:1000:\n")
        hosts = []
        if spec["hosts"]:
            with open(os.path.join(temp, "hosts"), "w") as file:
                file.write(spec["hosts"])
            hosts = ["--ro-bind", f"{temp}/hosts", "/etc/hosts"]
        command = [
            "bwrap", "--unshare-all", "--die-with-parent", "--uid", "1000", "--gid", "1000",
            "--hostname", "box.example.test", "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
            "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64", "--proc", "/proc", "--dev", "/dev",
            *hosts, "--ro-bind", f"{temp}/passwd", "/etc/passwd", "--ro-bind", f"{temp}/group", "/etc/group",
            "--ro-bind", prefix, prefix, "--ro-bind", etc, f"{prefix}/etc", "--bind", home, HOME,
            "--clearenv", "--setenv", "PATH", "/usr/bin", "--setenv", "HOME", HOME, "--setenv", "FOO", "bar",
            f"{prefix}/bin/ssh", "-G", *shlex.split(spec["args"]),
        ]
        result = subprocess.run(command, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
        if result.returncode != 0:
            raise SystemExit(f"ssh failed: {result.stderr}")
        lines = {}
        for line in result.stdout.replace(f"{prefix}/etc", "/etc/ssh").splitlines():
            keyword, _, value = line.partition(" ")
            if keyword in APPLIED:
                lines.setdefault(keyword, []).append(value)
        return lines


def main():
    os.umask(0o022)  # ssh refuses files and included directories that others may write.
    prefix = os.path.abspath(sys.argv[1])
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "testdata", "ssh-config")
    os.makedirs(root, exist_ok=True)
    version = subprocess.run([f"{prefix}/bin/ssh", "-V"], capture_output=True, text=True).stderr.split(",")[0]
    baseline = run(prefix, CASES["defaults"])
    for name, spec in CASES.items():
        lines = run(prefix, spec)
        out = [f"# Written by tools/make-ssh-config-corpus.py from {version}.\n", "=== args\n", spec["args"] + "\n"]
        files = {".ssh/config": spec["user"], **spec["files"]}
        if spec["system"]:
            files["etc:ssh_config"] = spec["system"]
        for path, text in files.items():
            out += [f"=== file {path}\n", text]
        if spec["hosts"]:
            out += ["=== hosts\n", spec["hosts"]]
        out.append("=== ssh -G\n")
        for keyword in APPLIED:
            values = lines.get(keyword, [])
            if name == "defaults" or values != baseline.get(keyword, []):
                # "-keyword" records that ssh no longer reports it.
                out += [f"{keyword} {value}\n" for value in values] or ([f"-{keyword}\n"] if keyword in baseline else [])
        with open(os.path.join(root, name + ".txt"), "w", newline="") as file:
            file.write("".join(out))
    print(f"{len(CASES)} cases")


if __name__ == "__main__":
    main()
