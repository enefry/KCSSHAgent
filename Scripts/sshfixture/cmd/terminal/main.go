// Isolated, single-use SSH peer for the embedded terminal tests. It has no
// shell, OS accounts, disk keys or port forwarding. Only loopback is bound.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"golang.org/x/crypto/ssh"
)

// Carry a nested SSH handshake entirely in memory. Never dial the supplied destination.
type channelConn struct {
	ssh.Channel
	parent net.Conn
}

func (c channelConn) LocalAddr() net.Addr                { return c.parent.LocalAddr() }
func (c channelConn) RemoteAddr() net.Addr               { return c.parent.RemoteAddr() }
func (c channelConn) SetDeadline(t time.Time) error      { return c.parent.SetDeadline(t) }
func (c channelConn) SetReadDeadline(t time.Time) error  { return c.parent.SetReadDeadline(t) }
func (c channelConn) SetWriteDeadline(t time.Time) error { return c.parent.SetWriteDeadline(t) }

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	host, err := ssh.NewSignerFromKey(private)
	if err != nil {
		return err
	}
	if len(os.Args) < 2 || len(os.Args) > 3 {
		return errors.New("expected test public key or password mode")
	}
	peer := os.Args[1]
	closeImmediately := false
	slowAuth := false
	reportRejection := false
	jump, deny := false, false
	if len(os.Args) == 3 {
		switch os.Args[2] {
		case "--close-immediately":
			closeImmediately = true
		case "--jump", "--deny-jump", "--drop-jump", "--auth-jump":
			jump, deny = true, os.Args[2] == "--deny-jump"
		case "--slow-auth":
			slowAuth = true
		case "--report-rejection":
			reportRejection = true
		default:
			return errors.New("unexpected option")
		}
	}
	invalid := errors.New("unexpected authentication")
	configFor := func(hostKey ssh.Signer, user, password string) *ssh.ServerConfig {
		config := &ssh.ServerConfig{MaxAuthTries: 1}
		if reportRejection {
			// With one attempt the Go server disconnects instead of sending
			// USERAUTH_FAILURE. Exercise both responses to a single request.
			config.MaxAuthTries = 2
		}
		if peer == "password" {
			config.PasswordCallback = func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
				if c.User() != user || !bytes.Equal(pass, []byte(password)) {
					return nil, invalid
				}
				return &ssh.Permissions{}, nil
			}
		} else {
			if reportRejection {
				config.VerifiedPublicKeyCallback = func(ssh.ConnMetadata, ssh.PublicKey, *ssh.Permissions, string) (*ssh.Permissions, error) {
					return nil, invalid
				}
			}
			config.PublicKeyCallback = func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
				if c.User() != user || base64.StdEncoding.EncodeToString(key.Marshal()) != peer {
					return nil, invalid
				}
				return &ssh.Permissions{}, nil
			}
		}
		config.AddHostKey(hostKey)
		return config
	}
	config := configFor(host, "fixture", "fixture-only")
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer listener.Close()
	listener.SetDeadline(time.Now().Add(15 * time.Second))
	var target *ssh.ServerConfig
	var trap *net.TCPListener
	if jump {
		// Detect any direct fallback on the advertised loopback destination.
		trap, err = net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return err
		}
		defer trap.Close()
		go func() {
			if bypass, err := trap.Accept(); err == nil {
				bypass.Close()
				fmt.Println("DIRECT")
				os.Exit(2)
			}
		}()
		_, secret, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		targetHost, err := ssh.NewSignerFromKey(secret)
		if err != nil {
			return err
		}
		target = configFor(targetHost, "target", "target-only")
		fmt.Println(listener.Addr().(*net.TCPAddr).Port, ssh.FingerprintSHA256(host.PublicKey()), trap.Addr().(*net.TCPAddr).Port, ssh.FingerprintSHA256(targetHost.PublicKey()))
	} else {
		fmt.Println(listener.Addr().(*net.TCPAddr).Port, ssh.FingerprintSHA256(host.PublicKey()))
	}
	socket, err := listener.Accept()
	if err != nil {
		return err
	}
	defer socket.Close()
	if jump && os.Args[2] == "--drop-jump" {
		socket.Close()
		time.Sleep(200 * time.Millisecond)
		fmt.Println("DROPPED")
		return nil
	}
	deadline := 20 * time.Second
	if slowAuth {
		deadline = 40 * time.Second
	}
	socket.SetDeadline(time.Now().Add(deadline))
	conn, channels, requests, err := ssh.NewServerConn(socket, config)
	if err != nil && jump && os.Args[2] == "--auth-jump" {
		time.Sleep(200 * time.Millisecond)
		fmt.Println("REJECTED")
		return nil
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	go ssh.DiscardRequests(requests)
	next, ok := <-channels
	if jump {
		var destination struct {
			Host       string
			Port       uint32
			Origin     string
			OriginPort uint32
		}
		if !ok || next.ChannelType() != "direct-tcpip" || ssh.Unmarshal(next.ExtraData(), &destination) != nil ||
			destination.Host != "127.0.0.1" || int(destination.Port) != trap.Addr().(*net.TCPAddr).Port {
			return invalid
		}
		if deny {
			if err := next.Reject(ssh.Prohibited, "disabled"); err != nil {
				return err
			}
			conn.Wait()
			time.Sleep(200 * time.Millisecond)
			fmt.Println("DENIED")
			return nil
		}
		link, events, err := next.Accept()
		if err != nil {
			return err
		}
		defer link.Close()
		go ssh.DiscardRequests(events)
		inner, nested, requests, err := ssh.NewServerConn(channelConn{link, socket}, target)
		if err != nil {
			return err
		}
		defer inner.Close()
		go ssh.DiscardRequests(requests)
		conn = inner
		next, ok = <-nested
	}
	if !ok || next.ChannelType() != "session" {
		return invalid
	}
	channel, events, err := next.Accept()
	if err != nil {
		return err
	}
	pty := false
	for event := range events {
		switch event.Type {
		case "pty-req":
			var t struct {
				Term       string
				W, H, X, Y uint32
				Modes      string
			}
			pty = ssh.Unmarshal(event.Payload, &t) == nil && t.Term == "xterm-256color" && t.W > 0 && t.H > 0
			event.Reply(pty, nil)
		case "shell":
			if !pty {
				return invalid
			}
			event.Reply(true, nil)
		case "window-change":
			var t struct{ W, H, X, Y uint32 }
			if ssh.Unmarshal(event.Payload, &t) != nil || t.W != 98 || t.H != 32 {
				return invalid
			}
			data := make([]byte, len("测试\r"))
			if _, err := io.ReadFull(channel, data); err != nil {
				return err
			}
			if _, err := channel.Write(append([]byte("ready:"), data...)); err != nil {
				return err
			}
			channel.Close()
			if closeImmediately {
				time.Sleep(50 * time.Millisecond)
				conn.Close()
				return nil
			}
			conn.Wait()
			return nil
		default:
			event.Reply(false, nil)
		}
	}
	return invalid
}
