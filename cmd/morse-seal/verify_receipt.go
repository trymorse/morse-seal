package main

import (
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/trymorse/morse-seal/morsereceipt"
	"github.com/trymorse/morse-seal/verify"
)

func runVerifyReceipt(args []string) int {
	return runVerifyReceiptIO(args, verify.Root, os.Stdout, os.Stderr)
}

func runVerifyReceiptIO(args []string, root *x509.Certificate, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-receipt", flag.ContinueOnError)
	fs.SetOutput(stderr)
	env := fs.String("env", "prod", "expected receipt environment (prod or dev)")
	pinsPath := fs.String("pins", "", "enclave_pins.json to verify Nitro PCRs against")
	allowStandIn := fs.Bool("dev", false, "allow dev stand-in key attestation documents")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "Usage: morse-seal verify-receipt [--env prod|dev] --pins <file> [--dev] <bundle.json>")
		return 2
	}
	raw, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "morse-seal verify-receipt: %v\n", err)
		return 2
	}
	var pins []verify.Pin
	if *pinsPath != "" {
		pinBytes, err := os.ReadFile(*pinsPath)
		if err != nil {
			fmt.Fprintf(stderr, "morse-seal verify-receipt: read pins: %v\n", err)
			return 2
		}
		pins, err = verify.ParsePins(pinBytes)
		if err != nil {
			fmt.Fprintf(stderr, "morse-seal verify-receipt: parse pins: %v\n", err)
			return 2
		}
	} else if !*allowStandIn {
		fmt.Fprintln(stderr, "morse-seal verify-receipt: --pins <file> is required to verify Nitro PCRs offline")
		return 2
	}
	r, err := morsereceipt.VerifyBundle(raw, *env, *allowStandIn, verify.Expectation{
		Environment:   *env,
		Pins:          pins,
		Root:          root,
		SkipFreshness: true,
	})
	if err != nil {
		fmt.Fprintf(stderr, "morse-seal verify-receipt: FAILED: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Verified %s (%s, %s on %s, request=%s, response=%s)\n",
		r.ReceiptID, r.Environment, r.Route.Model, r.Route.Tier, r.Request.BodySHA256, r.Response.BodySHA256)
	return 0
}
