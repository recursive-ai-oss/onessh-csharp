// An SSH client and server over golang.org/x/crypto/ssh, written for this project from the package's published API documentation,
// so that the interoperability driver can use that library as a peer. The command line is shared with the other drivers here.
//
//	gossh client -addr HOST:PORT -user NAME -hostkey SHA256:... [options] OPERATION [ARGUMENT ...]
//	gossh server -listen 127.0.0.1:0 -hostkey-file FILE ... [options]
//
// Operations: exec COMMAND, shell, subsystem NAME, local LISTEN TARGET, unix-local LISTEN PATH, remote BIND TARGET,
// unix-remote PATH TARGET. The forwarding operations print "ready ADDRESS" and last until standard input ends.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

var (
	flags    = flag.NewFlagSet("gossh", flag.ExitOnError)
	addr     = flags.String("addr", "", "server to connect to")
	listen   = flags.String("listen", "127.0.0.1:0", "address to listen on")
	user     = flags.String("user", "", "user name")
	keyFile  = flags.String("key", "", "private key to log in with")
	certFile = flags.String("cert", "", "certificate for the key")
	password = flags.String("password", "", "password")
	method   = flags.String("auth", "publickey", "publickey, password or keyboard-interactive")
	hostKey  = flags.String("hostkey", "", "fingerprint of the server's host key")
	hostCA   = flags.String("hostca", "", "public key of the authority that signs host certificates")
	userCA   = flags.String("userca", "", "public key of the authority that signs user certificates")
	allowed  = flags.String("authorized", "", "authorized_keys file")
	jump     = flags.String("jump", "", "a server to go through, with the same credentials")
	jumpKey  = flags.String("jumphostkey", "", "fingerprint of the jump server's host key")
	agentFwd = flags.String("agent", "", "agent socket to forward")
	rekey    = flags.Uint64("rekey", 0, "bytes between key exchanges")
	kex      list
	ciphers  list
	macs     list
	hostAlgs list
	hostKeys list
)

func main() {
	if len(os.Args) < 2 {
		fail("usage: gossh client|server|version ...")
	}
	flags.Var(&kex, "kex", "key exchange algorithm (repeatable)")
	flags.Var(&ciphers, "cipher", "cipher (repeatable)")
	flags.Var(&macs, "mac", "MAC (repeatable)")
	flags.Var(&hostAlgs, "hostkeyalg", "host key algorithm (repeatable)")
	flags.Var(&hostKeys, "hostkey-file", "host private key (repeatable)")
	_ = flags.Parse(os.Args[2:])
	switch os.Args[1] {
	case "version":
		info, _ := debug.ReadBuildInfo()
		for _, m := range info.Deps {
			if m.Path == "golang.org/x/crypto" {
				fmt.Println("golang.org/x/crypto", m.Version, info.GoVersion)
			}
		}
	case "client":
		client(flags.Args())
	case "server":
		server()
	default:
		fail("unknown mode " + os.Args[1])
	}
}

func fail(what any) {
	fmt.Fprintln(os.Stderr, "gossh:", what)
	os.Exit(255)
}

func check(err error) {
	if err != nil {
		fail(err)
	}
}

func common() ssh.Config {
	return ssh.Config{KeyExchanges: kex, Ciphers: ciphers, MACs: macs, RekeyThreshold: *rekey}
}

func signer(path string) ssh.Signer {
	data, err := os.ReadFile(path)
	check(err)
	s, err := ssh.ParsePrivateKey(data)
	check(err)
	return s
}

func publicKey(path string) ssh.PublicKey {
	data, err := os.ReadFile(path)
	check(err)
	k, _, _, _, err := ssh.ParseAuthorizedKey(data)
	check(err)
	return k
}

func pinned(fingerprint string) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if ssh.FingerprintSHA256(key) != fingerprint {
			return errors.New("host key is " + ssh.FingerprintSHA256(key))
		}
		return nil
	}
}

func clientConfig(fingerprint string) *ssh.ClientConfig {
	config := &ssh.ClientConfig{Config: common(), User: *user, HostKeyAlgorithms: hostAlgs, HostKeyCallback: pinned(fingerprint)}
	if *hostCA != "" {
		authority := publicKey(*hostCA).Marshal()
		checker := &ssh.CertChecker{IsHostAuthority: func(k ssh.PublicKey, _ string) bool { return bytes.Equal(k.Marshal(), authority) }}
		config.HostKeyCallback = checker.CheckHostKey
	}
	switch *method {
	case "agent":
		conn, err := net.Dial("unix", *agentFwd)
		check(err)
		config.Auth = []ssh.AuthMethod{ssh.PublicKeysCallback(agent.NewClient(conn).Signers)}
	case "password":
		config.Auth = []ssh.AuthMethod{ssh.Password(*password)}
	case "keyboard-interactive":
		config.Auth = []ssh.AuthMethod{ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i := range answers {
				answers[i] = *password
			}
			return answers, nil
		})}
	default:
		s := signer(*keyFile)
		if *certFile != "" {
			cert, ok := publicKey(*certFile).(*ssh.Certificate)
			if !ok {
				fail("not a certificate")
			}
			var err error
			s, err = ssh.NewCertSigner(cert, s)
			check(err)
		}
		config.Auth = []ssh.AuthMethod{ssh.PublicKeys(s)}
	}
	return config
}

func connect() *ssh.Client {
	if *jump == "" {
		c, err := ssh.Dial("tcp", *addr, clientConfig(*hostKey))
		check(err)
		return c
	}
	first, err := ssh.Dial("tcp", *jump, clientConfig(*jumpKey))
	check(err)
	conn, err := first.Dial("tcp", *addr)
	check(err)
	c, channels, requests, err := ssh.NewClientConn(conn, *addr, clientConfig(*hostKey))
	check(err)
	return ssh.NewClient(c, channels, requests)
}

type both interface {
	io.ReadWriteCloser
}

func pump(a, b both) {
	var done sync.WaitGroup
	done.Add(2)
	half := func(to, from both) {
		defer done.Done()
		_, _ = io.Copy(to, from)
		if w, ok := to.(interface{ CloseWrite() error }); ok {
			_ = w.CloseWrite()
		} else {
			_ = to.Close()
		}
	}
	go half(a, b)
	go half(b, a)
	done.Wait()
	_ = a.Close()
	_ = b.Close()
}

func forward(listener net.Listener, dial func() (net.Conn, error)) {
	go func() {
		for {
			in, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				out, err := dial()
				if err != nil {
					fmt.Fprintln(os.Stderr, "gossh:", err)
					_ = in.Close()
					return
				}
				pump(in, out)
			}()
		}
	}()
	fmt.Println("ready", listener.Addr())
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func client(args []string) {
	if len(args) == 0 {
		fail("no operation")
	}
	c := connect()
	defer c.Close()
	switch args[0] {
	case "local", "unix-local":
		network := "tcp"
		if args[0] == "unix-local" {
			network = "unix"
		}
		l, err := net.Listen("tcp", args[1])
		check(err)
		forward(l, func() (net.Conn, error) { return c.Dial(network, args[2]) })
	case "remote":
		l, err := c.Listen("tcp", args[1])
		check(err)
		forward(l, func() (net.Conn, error) { return net.Dial("tcp", args[2]) })
	case "unix-remote":
		l, err := c.ListenUnix(args[1])
		check(err)
		forward(l, func() (net.Conn, error) { return net.Dial("tcp", args[2]) })
	default:
		session(c, args)
	}
}

func session(c *ssh.Client, args []string) {
	s, err := c.NewSession()
	check(err)
	defer s.Close()
	if *agentFwd != "" {
		check(agent.ForwardToRemote(c, *agentFwd))
		check(agent.RequestAgentForwarding(s))
	}
	input, err := s.StdinPipe()
	check(err)
	s.Stderr = os.Stderr
	// Wait is for a command or shell only, so a subsystem's output is read to its end here.
	var output io.Reader
	if args[0] == "subsystem" {
		output, err = s.StdoutPipe()
		check(err)
	} else {
		s.Stdout = os.Stdout
	}
	switch args[0] {
	case "exec":
		check(s.Start(args[1]))
	case "shell":
		check(s.RequestPty("xterm", 24, 80, ssh.TerminalModes{}))
		check(s.Shell())
	case "subsystem":
		check(s.RequestSubsystem(args[1]))
	default:
		fail("unknown operation " + args[0])
	}
	go func() {
		_, _ = io.Copy(input, os.Stdin)
		_ = input.Close()
	}()
	if output != nil {
		_, err = io.Copy(os.Stdout, output)
		check(err)
		return
	}
	err = s.Wait()
	var exit *ssh.ExitError
	if errors.As(err, &exit) {
		os.Exit(exit.ExitStatus())
	}
	if err != nil {
		fail(err)
	}
}

func server() {
	config := &ssh.ServerConfig{Config: common()}
	permit := func(key ssh.PublicKey) (*ssh.Permissions, error) {
		data, err := os.ReadFile(*allowed)
		if err != nil {
			return nil, err
		}
		for len(data) > 0 {
			entry, _, _, rest, err := ssh.ParseAuthorizedKey(data)
			if err != nil {
				break
			}
			if bytes.Equal(entry.Marshal(), key.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			data = rest
		}
		return nil, errors.New("key not authorized")
	}
	config.PublicKeyCallback = func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if _, isCert := key.(*ssh.Certificate); isCert {
			if *userCA == "" {
				return nil, errors.New("certificates are not accepted")
			}
			authority := publicKey(*userCA).Marshal()
			checker := &ssh.CertChecker{IsUserAuthority: func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), authority) }}
			return checker.Authenticate(meta, key)
		}
		return permit(key)
	}
	if *password != "" {
		config.PasswordCallback = func(_ ssh.ConnMetadata, given []byte) (*ssh.Permissions, error) {
			if string(given) != *password {
				return nil, errors.New("wrong password")
			}
			return &ssh.Permissions{}, nil
		}
		config.KeyboardInteractiveCallback = func(_ ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			answers, err := ask("", "", []string{"Password: "}, []bool{false})
			if err != nil || len(answers) != 1 || answers[0] != *password {
				return nil, errors.New("wrong answer")
			}
			return &ssh.Permissions{}, nil
		}
	}
	for _, path := range hostKeys {
		s := signer(path)
		if len(hostAlgs) > 0 && s.PublicKey().Type() == ssh.KeyAlgoRSA {
			withAlgorithms, ok := s.(ssh.AlgorithmSigner)
			if ok {
				restricted, err := ssh.NewSignerWithAlgorithms(withAlgorithms, hostAlgs)
				if err == nil {
					s = restricted
				}
			}
		}
		config.AddHostKey(s)
		if data, err := os.ReadFile(path + "-cert.pub"); err == nil {
			key, _, _, _, err := ssh.ParseAuthorizedKey(data)
			check(err)
			certified, err := ssh.NewCertSigner(key.(*ssh.Certificate), s)
			check(err)
			config.AddHostKey(certified)
		}
	}
	l, err := net.Listen("tcp", *listen)
	check(err)
	fmt.Println("listening", l.Addr().(*net.TCPAddr).Port)
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}()
	for {
		socket, err := l.Accept()
		check(err)
		go serve(socket, config)
	}
}

func serve(socket net.Conn, config *ssh.ServerConfig) {
	connection, channels, requests, err := ssh.NewServerConn(socket, config)
	if err != nil {
		fmt.Fprintln(os.Stderr, "gossh:", err)
		return
	}
	defer connection.Close()
	go globalRequests(connection, requests)
	for offered := range channels {
		switch offered.ChannelType() {
		case "session":
			channel, requests, err := offered.Accept()
			if err != nil {
				continue
			}
			go serveSession(connection, channel, requests)
		case "direct-tcpip":
			var target struct {
				Host   string
				Port   uint32
				Origin string
				From   uint32
			}
			if err := ssh.Unmarshal(offered.ExtraData(), &target); err != nil {
				_ = offered.Reject(ssh.ConnectionFailed, "bad request")
				continue
			}
			go join(offered, "tcp", net.JoinHostPort(target.Host, fmt.Sprint(target.Port)))
		case "direct-streamlocal@openssh.com":
			var target struct {
				Path     string
				Reserved string
				Port     uint32
			}
			if err := ssh.Unmarshal(offered.ExtraData(), &target); err != nil {
				_ = offered.Reject(ssh.ConnectionFailed, "bad request")
				continue
			}
			go join(offered, "unix", target.Path)
		default:
			_ = offered.Reject(ssh.UnknownChannelType, "unknown channel type")
		}
	}
}

func join(offered ssh.NewChannel, network, address string) {
	out, err := net.Dial(network, address)
	if err != nil {
		_ = offered.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	channel, requests, err := offered.Accept()
	if err != nil {
		_ = out.Close()
		return
	}
	go ssh.DiscardRequests(requests)
	pump(channel, out)
}

func relay(connection *ssh.ServerConn, l net.Listener, kind string, data func(net.Conn) []byte) {
	for {
		in, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			channel, requests, err := connection.OpenChannel(kind, data(in))
			if err != nil {
				_ = in.Close()
				return
			}
			go ssh.DiscardRequests(requests)
			pump(in, channel)
		}()
	}
}

func globalRequests(connection *ssh.ServerConn, requests <-chan *ssh.Request) {
	for request := range requests {
		switch request.Type {
		case "tcpip-forward":
			var bind struct {
				Host string
				Port uint32
			}
			if ssh.Unmarshal(request.Payload, &bind) != nil {
				_ = request.Reply(false, nil)
				continue
			}
			l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(bind.Port)))
			if err != nil {
				_ = request.Reply(false, nil)
				continue
			}
			port := uint32(l.Addr().(*net.TCPAddr).Port)
			var reply []byte
			if bind.Port == 0 {
				reply = ssh.Marshal(struct{ Port uint32 }{port})
			}
			_ = request.Reply(true, reply)
			go relay(connection, l, "forwarded-tcpip", func(in net.Conn) []byte {
				from := in.RemoteAddr().(*net.TCPAddr)
				return ssh.Marshal(struct {
					Host   string
					Port   uint32
					Origin string
					From   uint32
				}{bind.Host, port, from.IP.String(), uint32(from.Port)})
			})
		case "streamlocal-forward@openssh.com":
			var bind struct{ Path string }
			if ssh.Unmarshal(request.Payload, &bind) != nil {
				_ = request.Reply(false, nil)
				continue
			}
			l, err := net.Listen("unix", bind.Path)
			if err != nil {
				_ = request.Reply(false, nil)
				continue
			}
			_ = request.Reply(true, nil)
			go relay(connection, l, "forwarded-streamlocal@openssh.com", func(net.Conn) []byte {
				return ssh.Marshal(struct {
					Path     string
					Reserved string
				}{bind.Path, ""})
			})
		default:
			if request.WantReply {
				_ = request.Reply(false, nil)
			}
		}
	}
}

func serveSession(connection *ssh.ServerConn, channel ssh.Channel, requests <-chan *ssh.Request) {
	environment := os.Environ()
	started := false
	for request := range requests {
		var command *exec.Cmd
		switch request.Type {
		case "pty-req", "window-change":
			_ = request.Reply(true, nil)
			continue
		case "env":
			var variable struct{ Name, Value string }
			ok := ssh.Unmarshal(request.Payload, &variable) == nil
			if ok {
				environment = append(environment, variable.Name+"="+variable.Value)
			}
			_ = request.Reply(ok, nil)
			continue
		case "auth-agent-req@openssh.com":
			directory, err := os.MkdirTemp("", "agent")
			if err != nil {
				_ = request.Reply(false, nil)
				continue
			}
			path := filepath.Join(directory, "s")
			l, err := net.Listen("unix", path)
			if err != nil {
				_ = request.Reply(false, nil)
				continue
			}
			defer os.RemoveAll(directory)
			defer l.Close()
			environment = append(environment, "SSH_AUTH_SOCK="+path)
			go relay(connection, l, "auth-agent@openssh.com", func(net.Conn) []byte { return nil })
			_ = request.Reply(true, nil)
			continue
		case "exec":
			var exec_ struct{ Command string }
			if ssh.Unmarshal(request.Payload, &exec_) == nil {
				command = exec.Command("/bin/sh", "-c", exec_.Command)
			}
		case "shell":
			command = exec.Command("/bin/sh")
		case "subsystem":
			var subsystem struct{ Name string }
			if ssh.Unmarshal(request.Payload, &subsystem) == nil && subsystem.Name == "echo" {
				command = exec.Command("cat")
			}
		}
		if command == nil || started {
			_ = request.Reply(false, nil)
			continue
		}
		started = true
		command.Env = environment
		command.Stdout = channel
		command.Stderr = channel.Stderr()
		input, err := command.StdinPipe()
		if err == nil {
			err = command.Start()
		}
		if err != nil {
			_ = request.Reply(false, nil)
			continue
		}
		_ = request.Reply(true, nil)
		go func() {
			_, _ = io.Copy(input, channel)
			_ = input.Close()
		}()
		go func() {
			status := 0
			if err := command.Wait(); err != nil {
				status = 255
				var exit *exec.ExitError
				if errors.As(err, &exit) && exit.ExitCode() >= 0 {
					status = exit.ExitCode()
				}
			}
			_ = channel.CloseWrite()
			_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(status)}))
			_ = channel.Close()
		}()
	}
}
