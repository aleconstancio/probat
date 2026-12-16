// Command probat provides the zero-trust MCP proxy, offline AuditBundle/DSSE
// cryptographic verifier, 5-verb MCP stdio server, and local compliance demo.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/aleconstancio/probat/v2"
	"github.com/aleconstancio/probat/v2/engine"
	"github.com/aleconstancio/probat/v2/ledger"
	"github.com/aleconstancio/probat/v2/mcp"
)

var version = "dev"

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "version" || os.Args[1] == "--version") {
		fmt.Printf("probat %s\n", version)
		return
	}
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "demo":
		if err := runDemo(); err != nil {
			fmt.Fprintf(os.Stderr, "demo failed: %v\n", err)
			os.Exit(1)
		}
	case "verify":
		if err := runVerify(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "verify failed: %v\n", err)
			os.Exit(1)
		}
	case "proxy":
		if err := runProxy(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "proxy failed: %v\n", err)
			os.Exit(1)
		}
	case "mcp":
		if err := runMCP(); err != nil {
			fmt.Fprintf(os.Stderr, "mcp failed: %v\n", err)
			os.Exit(1)
		}
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: probat <demo | proxy [--ledger <path>] [--work <id>] [--privileged <csv>] -- <upstream-cmd...> | mcp | verify <bundle-or-dsse.json> [--pubkey <hex>] | version>")
}

func runVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	pubHex := fs.String("pubkey", "", "Ed25519 public key hex (required for DSSE envelopes; optional for self-describing bundles)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("bundle or DSSE file path is required")
	}
	// #nosec G304 -- CLI user explicitly passes the bundle or DSSE file path
	data, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}

	var pub ed25519.PublicKey
	if *pubHex != "" {
		b, decErr := hex.DecodeString(*pubHex)
		if decErr != nil {
			return fmt.Errorf("decode pubkey: %w", decErr)
		}
		pub = ed25519.PublicKey(b)
	}

	// Detect DSSE envelope vs native AuditBundle.
	var probe struct {
		PayloadType string `json:"payloadType"`
	}
	if err := json.Unmarshal(data, &probe); err == nil && probe.PayloadType != "" {
		var env ledger.DSSEEnvelope
		if err := json.Unmarshal(data, &env); err != nil {
			return err
		}
		bundle, err := ledger.VerifyDSSE(env, pub)
		if err != nil {
			return err
		}
		fmt.Printf("verified dsse: work=%s entries=%d hash=%s\n", bundle.WorkID, len(bundle.Entries), bundle.BundleHash[:16])
		return nil
	}

	var bundle ledger.AuditBundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		return err
	}
	var verifyErr error
	if len(pub) > 0 {
		verifyErr = ledger.VerifyBundle(bundle, pub)
	} else {
		verifyErr = ledger.VerifyBundleWithEmbeddedKey(bundle)
	}
	if verifyErr != nil {
		return verifyErr
	}
	fmt.Printf("verified bundle: work=%s entries=%d hash=%s\n", bundle.WorkID, len(bundle.Entries), bundle.BundleHash[:16])
	return nil
}

func runProxy(args []string) error {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	ledgerPath := fs.String("ledger", os.Getenv("PROBAT_LEDGER_FILE"), "optional append-only JSONL ledger file path")
	workID := fs.String("work", "proxy-session", "work ID for proxy audit entries")
	privCSV := fs.String("privileged", "", "comma-separated list of privileged upstream tool names")
	defaultPriv := fs.Bool("fail-closed", false, "treat unclassified tools as privileged")
	if err := fs.Parse(args); err != nil {
		return err
	}
	upArgs := fs.Args()
	if len(upArgs) == 0 {
		return fmt.Errorf("upstream MCP command is required after --")
	}

	eng, err := buildLocalEngine(*ledgerPath)
	if err != nil {
		return err
	}
	ctx := context.Background()
	up, err := mcp.StartStdioUpstream(ctx, upArgs[0], upArgs[1:]...)
	if err != nil {
		return err
	}
	defer func() { _ = up.Close() }()

	privSet := make(map[string]bool)
	for _, name := range strings.Split(*privCSV, ",") {
		if trimmed := strings.TrimSpace(name); trimmed != "" {
			privSet[trimmed] = true
		}
	}
	proxy := mcp.NewProxy(eng, envScope(), up, mcp.ProxyConfig{
		WorkID:            *workID,
		PrivilegedTools:   privSet,
		DefaultPrivileged: *defaultPriv,
	})
	return proxy.ServeStdio(ctx, os.Stdin, os.Stdout)
}

func runMCP() error {
	scope := envScope()
	if remoteURL := os.Getenv("PROBAT_URL"); remoteURL != "" {
		srv := mcp.NewRemoteServer(remoteURL, scope)
		return srv.ServeStdio(context.Background(), os.Stdin, os.Stdout)
	}
	eng, err := buildLocalEngine(os.Getenv("PROBAT_LEDGER_FILE"))
	if err != nil {
		return err
	}
	srv := mcp.NewServer(eng, scope)
	return srv.ServeStdio(context.Background(), os.Stdin, os.Stdout)
}

func buildLocalEngine(ledgerPath string) (*engine.Engine, error) {
	var opts []engine.Option
	var signer probat.Signer
	if keyHex := os.Getenv("PROBAT_SIGNING_KEY_HEX"); keyHex != "" {
		s, err := ledger.LoadEd25519SignerFromHex(keyHex)
		if err != nil {
			return nil, err
		}
		signer = s
		opts = append(opts, engine.WithSigner(s))
	} else {
		s, err := ledger.GenerateEd25519Signer()
		if err != nil {
			return nil, err
		}
		signer = s
		opts = append(opts, engine.WithSigner(s))
	}
	if ledgerPath != "" {
		fs, err := ledger.OpenFileStore(ledgerPath, signer)
		if err != nil {
			return nil, err
		}
		opts = append(opts, engine.WithLedger(fs))
	}
	return engine.New(opts...)
}

func envScope() probat.Scope {
	tenant := os.Getenv("PROBAT_TENANT_ID")
	if tenant == "" {
		tenant = "default"
	}
	return probat.Scope{
		TenantID:  tenant,
		SpaceID:   os.Getenv("PROBAT_SPACE_ID"),
		ActorID:   os.Getenv("PROBAT_ACTOR_ID"),
		MandateID: os.Getenv("PROBAT_MANDATE_ID"),
	}
}
