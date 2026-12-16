// Command trafficgen sends benign, browser-like traffic to the Juice Shop lab.
// Virtual users, one goroutine each, replay journeys recorded from a real
// browser session (D43) through Traefik's lab entry point (D39).
//
// Usage:
//
//	trafficgen -target http://traefik-lab.kube-system.svc.cluster.local:8100 -users 10 -rate 5 -duration 30m
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

// errUsage marks a mistake on the command line: main exits with status 2 for it.
var errUsage = errors.New("usage")

// config holds the command-line settings.
type config struct {
	target   string        // base URL of Traefik's lab entry point
	host     string        // Host header: tells Traefik which app we mean
	users    int           // concurrent virtual users
	rate     float64       // requests per second, all users together
	duration time.Duration // how long to run; 0 means until Ctrl-C or SIGTERM
	think    time.Duration // average pause between the steps of a journey
	seed     int64         // random seed: the same seed gives the same journeys
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "trafficgen:", err)
		if errors.Is(err, errUsage) {
			os.Exit(2)
		}
		os.Exit(1)
	}
}

// run holds the program's logic; its parameters let tests call it directly.
func run(args []string, stdout, stderr io.Writer) error {
	cfg, err := parseFlags(args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return nil // -h: the flag package already printed the flags
	}
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewJSONHandler(stdout, nil)) // one JSON object per line
	tpl, err := loadTemplates(templatesJSON)
	if err != nil {
		return err
	}

	// ctx ends on Ctrl-C or SIGTERM (what Kubernetes sends to stop a pod)...
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// ...or when -duration is over.
	if cfg.duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.duration)
		defer cancel()
	}

	// The rate limiter: one ticker shared by every user. Each tick lets exactly
	// one waiting user send one request, so all users together stay at -rate.
	ticker := time.NewTicker(time.Duration(float64(time.Second) / cfg.rate))
	defer ticker.Stop()

	logger.Info("starting", "target", cfg.target, "host", cfg.host, "users", cfg.users,
		"rate", cfg.rate, "duration", cfg.duration.String(), "think", cfg.think.String(), "journeys", len(tpl.Journeys), "steps", len(tpl.Steps))

	users := make([]*user, cfg.users)
	var wg sync.WaitGroup
	for i := range cfg.users {
		wg.Go(func() {
			u := newUser(i, cfg)
			users[i] = u // each goroutine writes only its own element
			u.browse(ctx, tpl, ticker.C, logger)
			logger.Info("user stopped", "user", i, "journeys", u.journeys, "requests", u.requests,
				"errors", u.errors, "statuses", u.statuses)
		})
	}
	wg.Wait() // after Wait, reading what the goroutines wrote is safe

	requests, errs := 0, 0
	for _, u := range users {
		requests += u.requests
		errs += u.errors
	}
	logger.Info("finished", "reason", context.Cause(ctx).Error(), "requests", requests, "errors", errs)
	return nil
}

// parseFlags reads the command line into a config and checks it.
func parseFlags(args []string, stderr io.Writer) (config, error) {
	var cfg config
	fs := flag.NewFlagSet("trafficgen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfg.target, "target", "", "base URL of Traefik's lab entry point (required)")
	fs.StringVar(&cfg.host, "host", "juice-shop.homelab.internal", "Host header to send")
	fs.IntVar(&cfg.users, "users", 10, "concurrent virtual users")
	fs.Float64Var(&cfg.rate, "rate", 5, "requests per second, all users together")
	fs.DurationVar(&cfg.duration, "duration", 0, "how long to run, e.g. 30m (0: until Ctrl-C)")
	fs.DurationVar(&cfg.think, "think", 3*time.Second, "average pause between the steps of a journey")
	fs.Int64Var(&cfg.seed, "seed", 1, "random seed for the journeys")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return config{}, err
		}
		return config{}, fmt.Errorf("%w: %v", errUsage, err)
	}
	switch {
	case cfg.target == "":
		return config{}, fmt.Errorf("%w: -target is required", errUsage)
	case cfg.users < 1:
		return config{}, fmt.Errorf("%w: -users must be at least 1, got %d", errUsage, cfg.users)
	case cfg.rate <= 0:
		return config{}, fmt.Errorf("%w: -rate must be above 0, got %g", errUsage, cfg.rate)
	case cfg.think < 0:
		return config{}, fmt.Errorf("%w: -think must not be negative, got %s", errUsage, cfg.think)
	}
	return cfg, nil
}
