// Command refusingproxy stands in for the egress proxy of a session Claude
// hosts, in the plugin's container test. It answers every request the way
// the word in a file says, so the test can switch it while it runs:
//
//	deny    a 403 with the proxy's deny header, as Claude's proxy answers for
//	        a host that is not on the allowed list
//	allow   the tunnel is opened
//	other   a 502, which is an error and not a refusal
//
// Usage: refusingproxy <listen address> <mode file>
package main

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: refusingproxy <listen address> <mode file>")
		os.Exit(2)
	}
	listener, err := net.Listen("tcp", os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go answer(conn, os.Args[2])
	}
}

func answer(conn net.Conn, modeFile string) {
	defer conn.Close()
	if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
		return
	}
	mode, _ := os.ReadFile(modeFile)
	switch strings.TrimSpace(string(mode)) {
	case "deny":
		_, _ = conn.Write([]byte("HTTP/1.1 403 Forbidden (agent proxy: no rule or network setting allows this host)\r\nX-Deny-Reason: host_not_allowed\r\nContent-Length: 0\r\n\r\n"))
	case "allow":
		_, _ = conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		// Held open for a moment, as a tunnel would be.
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		_, _ = conn.Read(make([]byte, 1))
	default:
		_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
	}
}
