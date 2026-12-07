// main.go - keyinv: inventário portátil de criptografia vulnerável a quântica (Go 1.25+)
// 100% biblioteca padrão. Nunca imprime material de chave — apenas local, linha e padrão.
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/csv"
	"flag"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type rule struct {
	label  string
	rx     *regexp.Regexp
	family string
}

type finding struct {
	where  string
	line   int
	found  string
	family string
	note   string
}

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "venv": true, ".venv": true,
	"dist": true, "build": true, "target": true, "vendor": true, "__pycache__": true,
}

var allowedExt = map[string]bool{
	".py": true, ".js": true, ".ts": true, ".go": true, ".rs": true,
	".java": true, ".kt": true, ".sol": true, ".json": true, ".yml": true,
	".yaml": true, ".toml": true, ".conf": true, ".properties": true,
	".xml": true, ".env": true, ".sh": true, ".md": true,
}

var pemPrivateKeyRx = regexp.MustCompile(`-----BEGIN ((?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----`)

var rules = []rule{
	{"RSA / RS256", regexp.MustCompile(`\b(RS256|RS384|RS512|PS256|rsa-sha2|ssh-rsa|RSA_PKCS1|rsa\.GenerateKey|generate_private_key\(\s*public_exponent|SHA256withRSA)`), "RSA"},
	{"ECDSA / ES256", regexp.MustCompile(`\b(ES256|ES384|ES512|ecdsa|ECDSA|prime256v1|secp256r1|P-256|P-384|SHA256withECDSA)\b`), "ECC"},
	{"secp256k1", regexp.MustCompile(`\b(secp256k1|ES256K)\b`), "ECC"},
	{"Ed25519 / EdDSA", regexp.MustCompile(`\b(Ed25519|ed25519|EdDSA|ssh-ed25519)\b`), "ECC"},
	{"ECDH / X25519", regexp.MustCompile(`\b(ECDH|ecdh|X25519|x25519)\b`), "ECC"},
	{"Diffie-Hellman", regexp.MustCompile(`\b(DHE|modp|diffie-hellman|dhparam)\b`), "DH"},
}

func scanFile(path string) []finding {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var out []finding
	scanner := bufio.NewScanner(f)
	// Buffer expandido (até 4 MB por linha) para não falhar em arquivos minificados
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)

	for lineNum := 1; scanner.Scan(); lineNum++ {
		line := scanner.Text()
		if m := pemPrivateKeyRx.FindStringSubmatch(line); len(m) > 1 {
			out = append(out, finding{
				where:  path,
				line:   lineNum,
				found:  fmt.Sprintf("PRIVATE KEY IN REPO (%s)", m[1]),
				family: "SECRET",
				note:   "rotacione imediatamente e remova do histórico Git",
			})
		}
		for _, r := range rules {
			if r.rx.MatchString(line) {
				out = append(out, finding{
					where:  path,
					line:   lineNum,
					found:  r.label,
					family: r.family,
				})
			}
		}
	}
	return out
}

func scanTree(root string) []finding {
	paths := make(chan string, 256)
	results := make(chan []finding, 256)

	var wg sync.WaitGroup
	workers := runtime.NumCPU()
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range paths {
				if found := scanFile(p); len(found) > 0 {
					results <- found
				}
			}
		}()
	}

	go func() {
		defer close(paths)
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if skipDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			ext := strings.ToLower(filepath.Ext(d.Name()))
			if !allowedExt[ext] && !strings.HasPrefix(d.Name(), ".env") {
				return nil
			}
			paths <- p
			return nil
		})
	}()

	go func() {
		wg.Wait()
		close(results)
	}()

	var all []finding
	for batch := range results {
		all = append(all, batch...)
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].where != all[j].where {
			return all[i].where < all[j].where
		}
		if all[i].line != all[j].line {
			return all[i].line < all[j].line
		}
		return all[i].found < all[j].found
	})
	return all
}

func scanSSH() []finding {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	matches, err := filepath.Glob(filepath.Join(home, ".ssh", "*.pub"))
	if err != nil {
		return nil
	}
	sort.Strings(matches)

	var out []finding
	for _, p := range matches {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		fields := strings.Fields(string(data))
		if len(fields) == 0 {
			continue
		}
		kind := fields[0]
		fam := "RSA"
		if strings.Contains(kind, "ed25519") || strings.Contains(kind, "ecdsa") {
			fam = "ECC"
		}
		out = append(out, finding{
			where:  p,
			line:   1,
			found:  "SSH key type: " + kind,
			family: fam,
		})
	}
	return out
}

func checkP256CAs(addr string, chain []*x509.Certificate) []finding {
	var out []finding
	for _, cert := range chain {
		if !cert.IsCA {
			continue
		}
		if pub, ok := cert.PublicKey.(*ecdsa.PublicKey); ok && pub.Curve == elliptic.P256() {
			name := cert.Subject.CommonName
			if name == "" {
				name = cert.Subject.String()
			}
			out = append(out, finding{
				where:  addr,
				found:  fmt.Sprintf("CA Certificate ECDSA P-256 (%s)", name),
				family: "ECC",
				note:   "CRÍTICO: Chrome deixará de confiar em CAs P-256 em 15/03/2027",
			})
		}
	}
	return out
}

func scanTLS(host string) []finding {
	addr := host
	if _, _, err := net.SplitHostPort(host); err != nil {
		addr = net.JoinHostPort(host, "443")
	}

	// CurvePreferences nil: Go 1.25+ negocia X25519MLKEM768 automaticamente em TLS 1.3
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		MinVersion: tls.VersionTLS13,
	})
	if err != nil {
		return []finding{{
			where:  addr,
			found:  "TLS 1.3 Handshake Error",
			family: "TLS",
			note:   err.Error(),
		}}
	}
	defer conn.Close()

	state := conn.ConnectionState()
	var out []finding

	if state.CurveID == tls.X25519MLKEM768 {
		out = append(out, finding{
			where:  addr,
			found:  "TLS 1.3 Key Exchange: X25519MLKEM768",
			family: "PQC-HYBRID",
			note:   "OK: negociação híbrida pós-quântica ativa",
		})
	} else {
		out = append(out, finding{
			where:  addr,
			found:  fmt.Sprintf("TLS 1.3 Key Exchange: %v", state.CurveID),
			family: "CLASSICAL",
			note:   "ATENÇÃO: fallback clássico; habilite X25519MLKEM768",
		})
	}

	chain := state.PeerCertificates
	if len(state.VerifiedChains) > 0 {
		chain = state.VerifiedChains[0]
	}
	out = append(out, checkP256CAs(addr, chain)...)
	return out
}

func parseHosts(hostsFlag string) []string {
	var hosts []string
	for _, h := range strings.Split(hostsFlag, ",") {
		h = strings.TrimSpace(h)
		if h != "" {
			hosts = append(hosts, h)
		}
	}
	return hosts
}

func main() {
	dir := flag.String("dir", "", "Módulo Repo: diretório raiz do repositório para varredura de código")
	includeSSH := flag.Bool("ssh", false, "Módulo SSH: incluir chaves públicas de ~/.ssh/*.pub no inventário")
	hostsFlag := flag.String("host", "", "Módulo TLS: hostname[:porta] (ou lista separada por vírgula) para auditar TLS 1.3 PQC e CA ECDSA P-256")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Uso: %s [módulos]\n\n", os.Args[0])
		fmt.Fprintln(os.Stderr, "Cada módulo é independente e pode ser executado isoladamente ou combinado:")
		flag.PrintDefaults()
		fmt.Fprintln(os.Stderr, "\nExemplos:")
		fmt.Fprintf(os.Stderr, "  %s -dir ./meu-repo\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -ssh\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -host cloudflare.com,dev.to\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -dir ./meu-repo -ssh -host seu-dominio.com.br > crypto-inventory.csv\n", os.Args[0])
	}
	flag.Parse()

	hosts := parseHosts(*hostsFlag)
	if *dir == "" && !*includeSSH && len(hosts) == 0 {
		fmt.Fprintln(os.Stderr, "Erro: informe pelo menos um módulo (-dir, -ssh ou -host).")
		flag.Usage()
		os.Exit(2)
	}

	var findings []finding
	if *dir != "" {
		findings = append(findings, scanTree(*dir)...)
	}
	if *includeSSH {
		findings = append(findings, scanSSH()...)
	}
	for _, h := range hosts {
		findings = append(findings, scanTLS(h)...)
	}

	w := csv.NewWriter(os.Stdout)
	defer w.Flush()

	_ = w.Write([]string{"where", "line", "found", "family", "note", "owner", "created", "can_we_rotate"})
	for _, f := range findings {
		_ = w.Write([]string{f.where, strconv.Itoa(f.line), f.found, f.family, f.note, "", "", ""})
	}
}
