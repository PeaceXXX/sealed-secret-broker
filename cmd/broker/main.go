// Command broker runs the sealed-secret-broker HTTP service, or with
// -demo runs an in-process end-to-end scenario and exits.
package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/PeaceXXX/sealed-secret-broker/internal/broker"
)

func main() {
	demo := flag.Bool("demo", false, "run in-process demo scenario and exit")
	addr := flag.String("addr", ":8080", "listen address")
	flag.Parse()

	key, err := masterKey()
	if err != nil {
		log.Fatal(err)
	}
	b, err := broker.New(key)
	if err != nil {
		log.Fatal(err)
	}
	if *demo {
		runDemo(b)
		return
	}
	log.Printf("sealed-secret-broker listening on %s", *addr)
	log.Fatal(http.ListenAndServe(*addr, (&broker.Server{B: b}).Handler()))
}

// masterKey reads MASTER_KEY_HEX (64 hex chars) or generates an ephemeral
// demo key. Production: the master key never leaves an HSM/KMS.
func masterKey() ([]byte, error) {
	if h := os.Getenv("MASTER_KEY_HEX"); h != "" {
		return hex.DecodeString(h)
	}
	log.Print("MASTER_KEY_HEX unset: using ephemeral demo master key (secrets will not survive restart)")
	return broker.GenerateMasterKey()
}

func runDemo(b *broker.Broker) {
	const measurement = "9f2c1ab4e5d60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
	policy := broker.Policy{
		Tenant:              "acme-payments",
		AllowedMeasurements: []string{measurement},
		MinTCBVersion:       7,
		MaxEvidenceAge:      2 * time.Minute,
	}
	must(b.Create("db-password", []byte("s3cr3t-db-password"), policy))
	fmt.Println("1. sealed secret 'db-password' for tenant acme-payments (measurement allowlist, TCB >= 7)")

	good := broker.Evidence{Tenant: "acme-payments", Workload: "checkout-api",
		Measurement: measurement, TCBVersion: 9, Nonce: "nonce-001", IssuedAt: time.Now()}
	rel, err := b.Release("db-password", good)
	must(err)
	fmt.Printf("2. attested workload released secret: %q (lease until %s)\n",
		rel.Plaintext, rel.ExpiresAt.Format(time.RFC3339))

	bad := good
	bad.Measurement = "deadbeef"
	bad.Nonce = "nonce-002"
	_, err = b.Release("db-password", bad)
	fmt.Printf("3. wrong measurement denied: %v\n", err)

	_, err = b.Release("db-password", good) // same nonce again
	fmt.Printf("4. nonce replay denied: %v\n", err)

	must(b.Revoke("db-password"))
	fresh := good
	fresh.Nonce = "nonce-003"
	_, err = b.Release("db-password", fresh)
	fmt.Printf("5. after revoke, release denied: %v\n", err)

	entries := b.Audit()
	fmt.Printf("6. audit chain: %d entries, valid=%v\n", len(entries), broker.VerifyAudit(entries) == 0)
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
