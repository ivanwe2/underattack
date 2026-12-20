package main

// Live mode (P8, T3). Four kinds of goroutine, connected by channels:
//
//	follow, one per Traefik pod ──┐
//	follow, one per Traefik pod ──┼─ lines ─> scoreLoop ─ events ─> windowLoop ─> metrics
//	        (started and restarted by watchPods)          (batches,      (owns the Buckets, scores
//	                                                       model service)  every 10 seconds)
//
// Only windowLoop touches the Buckets, so they need no lock: the channel hands each event over. Every loop ends when
// ctx is cancelled (SIGTERM from Kubernetes, or Ctrl+C).

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/ivanwe2/underattack/internal/features"
	"github.com/ivanwe2/underattack/internal/parse/lab"
	"github.com/ivanwe2/underattack/internal/parse/traefik"
	"github.com/ivanwe2/underattack/internal/schema"
	"github.com/ivanwe2/underattack/internal/window"
)

// logSource is where the access logs come from: Kubernetes in the cluster (k8sSource), a fake in the tests.
type logSource interface {
	// pods returns the names of the Traefik pods that are ready now.
	pods(ctx context.Context) ([]string, error)
	// follow streams one pod's log from since, each line starting with its RFC 3339 time, until the pod's container
	// stops or ctx is cancelled.
	follow(ctx context.Context, pod string, since time.Time) (io.ReadCloser, error)
}

type liveConfig struct {
	lag       time.Duration // how long to wait for a bucket's late lines before scoring it
	batchWait time.Duration // the longest a request waits for its batch to the model service
	podsEvery time.Duration // how often to look for new or restarted Traefik pods
	retries   int           // model service calls per batch before the batch is dropped
}

func runLive(ctx context.Context, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("tailer live", flag.ContinueOnError)
	fs.SetOutput(stderr)
	modelsPath := fs.String("models", "", "window models (JSON), from detector_ml.windows train (required)")
	svcURL := fs.String("service", "http://model-service:8000", "model service URL")
	listen := fs.String("listen", ":9090", "address for /metrics and /healthz")
	namespace := fs.String("namespace", "kube-system", "Traefik's namespace")
	service := fs.String("traefik-service", "traefik-lab", "the Service whose pods log the lab's requests (D39)")
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig file; empty: the pod's service account (in the cluster)")
	backfill := fs.Duration("backfill", 5*time.Minute, "read this much of the logs at start, so both windows are full at once")
	cfg := liveConfig{retries: 3}
	fs.DurationVar(&cfg.lag, "lag", 5*time.Second, "wait this long for late lines before scoring a bucket")
	fs.DurationVar(&cfg.batchWait, "batch-wait", time.Second, "send a batch to the model service at least this often")
	fs.DurationVar(&cfg.podsEvery, "pods-every", 15*time.Second, "look for new or restarted Traefik pods this often")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *modelsPath == "" {
		return fmt.Errorf("%w: -models is required", errUsage)
	}

	logger := slog.New(slog.NewJSONHandler(stderr, nil)) // one JSON object per line, as kubectl logs shows it
	models, err := window.Load(*modelsPath)
	if err != nil {
		return err
	}
	src, err := newK8sSource(*kubeconfig, *namespace, *service)
	if err != nil {
		return err
	}
	svc, err := connect(ctx, *svcURL, logger)
	if err != nil {
		return err
	}
	m := newMetrics(svc.model, *modelsPath)

	srv := &http.Server{Addr: *listen, Handler: m.handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("metrics server", "err", err)
		}
	}()
	logger.Info("started", "model", svc.model, "threshold", svc.threshold, "namespace", *namespace,
		"traefik_service", *service, "listen", *listen)

	lines := make(chan schema.Request, 10000) // fan-in: every follower sends here
	events := make(chan window.Event, 10000)
	ticker := time.NewTicker(window.Step)
	defer ticker.Stop()
	var wg sync.WaitGroup
	wg.Go(func() { watchPods(ctx, src, time.Now().Add(-*backfill), cfg, lines, m, logger) })
	wg.Go(func() { scoreLoop(ctx, svc, lines, events, cfg, m, logger) })
	wg.Go(func() { windowLoop(ctx, models, events, ticker.C, cfg.lag, m) })

	<-ctx.Done()
	logger.Info("stopping", "reason", context.Cause(ctx).Error())
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Shutdown(shutdown)
	wg.Wait()
	return nil
}

// connect waits for the model service: in the cluster the tailer may start first. A model service that answers but
// expects other features is an error at once, since waiting won't fix it.
func connect(ctx context.Context, url string, logger *slog.Logger) (*service, error) {
	for {
		svc, err := newService(ctx, url)
		if err == nil {
			return svc, nil
		}
		var refused *mismatchError
		if errors.As(err, &refused) {
			return nil, err
		}
		logger.Warn("model service not ready, retrying in 5 s", "err", err)
		select {
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		case <-time.After(5 * time.Second):
		}
	}
}

// followed is what a finished follower reports to watchPods.
type followed struct {
	pod  string
	last time.Time // the time of the last line it read
	err  error
}

// watchPods keeps one follower running for every ready Traefik pod. A follower ends when its pod or container stops,
// or its stream breaks; the next look restarts it where it stopped, so a Traefik restart loses no lines and repeats
// none. Pods that are gone are forgotten.
func watchPods(ctx context.Context, src logSource, start time.Time, cfg liveConfig, lines chan<- schema.Request,
	m *metrics, logger *slog.Logger) {
	type state struct {
		running bool
		since   time.Time
	}
	pods := map[string]*state{}
	done := make(chan followed)
	look := func() {
		names, err := src.pods(ctx)
		if err != nil {
			logger.Warn("listing Traefik pods", "err", err)
			return
		}
		ready := map[string]bool{}
		for _, name := range names {
			ready[name] = true
			st, ok := pods[name]
			if !ok {
				st = &state{since: start}
				pods[name] = st
			}
			if st.running {
				continue
			}
			st.running = true
			logger.Info("following", "pod", name, "since", st.since)
			go func(pod string, since time.Time) {
				last, err := follow(ctx, src, pod, since, lines, m, logger)
				select {
				case done <- followed{pod, last, err}:
				case <-ctx.Done():
				}
			}(name, st.since)
		}
		for name, st := range pods {
			if !ready[name] && !st.running {
				delete(pods, name)
			}
		}
		m.setStreams(countRunning(pods, func(st *state) bool { return st.running }))
	}

	ticker := time.NewTicker(cfg.podsEvery)
	defer ticker.Stop()
	look()
	for {
		select {
		case <-ctx.Done():
			return
		case f := <-done:
			st := pods[f.pod]
			st.running = false
			if f.last.After(st.since) {
				st.since = f.last
			}
			logger.Info("log stream ended", "pod", f.pod, "last_line", f.last, "err", errString(f.err))
			m.setStreams(countRunning(pods, func(st *state) bool { return st.running }))
		case <-ticker.C:
			look()
		}
	}
}

func countRunning[S any](pods map[string]S, running func(S) bool) int {
	n := 0
	for _, st := range pods {
		if running(st) {
			n++
		}
	}
	return n
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// follow reads one pod's log stream and sends each lab request to lines. It returns the time of the last line it
// read. The stream starts at whole seconds (Kubernetes rounds SinceTime down), so lines up to since, which an earlier
// follower already read, are skipped. A line that can't be parsed is counted and skipped: in live mode one bad line
// must not stop the detector.
func follow(ctx context.Context, src logSource, pod string, since time.Time, lines chan<- schema.Request, m *metrics,
	logger *slog.Logger) (time.Time, error) {
	stream, err := src.follow(ctx, pod, since)
	if err != nil {
		return since, err
	}
	defer stream.Close()
	parser := traefik.Parser{Host: lab.Host}
	last := since
	sc := bufio.NewScanner(stream)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		ts, rest, ok := bytes.Cut(sc.Bytes(), []byte(" "))
		t, err := time.Parse(time.RFC3339Nano, string(ts))
		if !ok || err != nil {
			m.badLine()
			continue
		}
		if !t.After(since) {
			continue
		}
		last = t
		req, ok, err := parser.ParseLine(rest)
		if err != nil {
			m.badLine()
			logger.Warn("unreadable log line", "pod", pod, "err", err)
			continue
		}
		if !ok {
			continue // Traefik's own log, or another host
		}
		select {
		case lines <- req:
		case <-ctx.Done():
			return last, ctx.Err()
		}
	}
	return last, sc.Err()
}

// scoreLoop collects requests into batches and scores them: when a batch is full, or batchWait after the last one.
// While the model service is down, a batch is retried a few times and then dropped and counted: its requests are
// missing from the windows, and the dashboard shows that P can't be trusted then.
func scoreLoop(ctx context.Context, svc *service, lines <-chan schema.Request, events chan<- window.Event,
	cfg liveConfig, m *metrics, logger *slog.Logger) {
	var batch []schema.Request
	flush := func() {
		if len(batch) == 0 {
			return
		}
		rows := make([][]float64, len(batch))
		for i, r := range batch {
			rows[i] = features.Extract(r.Method, r.Path, r.Query)
		}
		scores, err := predictWithRetries(ctx, svc, rows, cfg.retries, m)
		if err != nil {
			if ctx.Err() == nil {
				logger.Error("model service: batch dropped", "requests", len(batch), "err", err)
				m.dropped(len(batch))
			}
			batch = batch[:0]
			return
		}
		for i, r := range batch {
			e := window.Event{Time: r.Time, Flagged: scores[i] > svc.threshold, FailedLogin: failedLogin(r)}
			m.scored(e)
			select {
			case events <- e:
			case <-ctx.Done():
				return
			}
		}
		batch = batch[:0]
	}
	ticker := time.NewTicker(cfg.batchWait)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case r := <-lines:
			batch = append(batch, r)
			if len(batch) >= svc.maxRows {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

func predictWithRetries(ctx context.Context, svc *service, rows [][]float64, tries int, m *metrics) ([]float64, error) {
	var err error
	for try := range tries {
		start := time.Now()
		var scores []float64
		if scores, err = svc.predict(ctx, rows); err == nil {
			m.modelCall(time.Since(start))
			return scores, nil
		}
		m.modelError()
		if try == tries-1 {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(1<<try) * time.Second): // 1 s, 2 s, 4 s
		}
	}
	return nil, err
}

// windowLoop owns the buckets: it adds the scored requests, and at every tick scores both windows that end lag
// before now (so a bucket's late lines are in) and forgets what no window needs any more.
func windowLoop(ctx context.Context, models window.Models, events <-chan window.Event, ticks <-chan time.Time,
	lag time.Duration, m *metrics) {
	b := window.NewBuckets()
	for {
		select {
		case <-ctx.Done():
			return
		case e := <-events:
			b.Add(e)
		case now := <-ticks:
			end := now.Add(-lag)
			m.setWindows(b.Sum(end, time.Minute), b.Sum(end, 5*time.Minute), models.Score(b, end), now)
			b.Forget(end.Add(-5*time.Minute - window.Step))
		}
	}
}
