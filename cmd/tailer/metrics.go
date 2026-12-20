package main

import (
	"net/http"
	"path/filepath"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/ivanwe2/underattack/internal/window"
)

// metrics is what live mode exports to Prometheus. It has its own registry, so the tests can make as many as they
// like and nothing global is shared.
type metrics struct {
	reg          *prometheus.Registry
	p            *prometheus.GaugeVec // by window: "1m", "5m"
	requests     *prometheus.GaugeVec
	flagged      *prometheus.GaugeVec
	failedLogins *prometheus.GaugeVec
	lastScore    prometheus.Gauge
	scoredTotal  prometheus.Counter
	flaggedTotal prometheus.Counter
	failedTotal  prometheus.Counter
	droppedTotal prometheus.Counter
	modelErrors  prometheus.Counter
	modelSeconds prometheus.Histogram
	badLines     prometheus.Counter
	streams      prometheus.Gauge
}

func newMetrics(model, windowModels string) *metrics {
	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	f := promauto.With(reg)
	byWindow := func(name, help string) *prometheus.GaugeVec {
		return f.NewGaugeVec(prometheus.GaugeOpts{Name: name, Help: help}, []string{"window"})
	}
	m := &metrics{
		reg: reg,
		p: byWindow("underattack_p_under_attack",
			"P(under attack) from the window model of each window length (D51); the alarm is either one above 0.5."),
		requests:     byWindow("underattack_window_requests", "Requests in the window."),
		flagged:      byWindow("underattack_window_flagged", "Requests in the window that the per-request model flagged."),
		failedLogins: byWindow("underattack_window_failed_logins", "Logins in the window that Juice Shop answered with 401."),
		lastScore: f.NewGauge(prometheus.GaugeOpts{Name: "underattack_last_score_timestamp_seconds",
			Help: "When the windows were last scored (Unix time); it stops moving if the tailer hangs."}),
		scoredTotal:  f.NewCounter(prometheus.CounterOpts{Name: "underattack_requests_scored_total", Help: "Requests scored."}),
		flaggedTotal: f.NewCounter(prometheus.CounterOpts{Name: "underattack_requests_flagged_total", Help: "Requests flagged."}),
		failedTotal:  f.NewCounter(prometheus.CounterOpts{Name: "underattack_failed_logins_total", Help: "Failed logins."}),
		droppedTotal: f.NewCounter(prometheus.CounterOpts{Name: "underattack_requests_dropped_total",
			Help: "Requests dropped because the model service failed; the windows miss them."}),
		modelErrors: f.NewCounter(prometheus.CounterOpts{Name: "underattack_model_errors_total",
			Help: "Failed calls to the model service."}),
		modelSeconds: f.NewHistogram(prometheus.HistogramOpts{Name: "underattack_model_request_seconds",
			Help: "Duration of a successful call to the model service.", Buckets: prometheus.ExponentialBuckets(0.001, 2, 12)}),
		badLines: f.NewCounter(prometheus.CounterOpts{Name: "underattack_bad_lines_total",
			Help: "Log lines that couldn't be read; they are skipped."}),
		streams: f.NewGauge(prometheus.GaugeOpts{Name: "underattack_log_streams", Help: "Traefik pods being followed."}),
	}
	f.NewGauge(prometheus.GaugeOpts{Name: "underattack_info", Help: "Which models the tailer runs with.",
		ConstLabels: prometheus.Labels{"model": model, "window_models": filepath.Base(windowModels)}}).Set(1)
	return m
}

func (m *metrics) handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{}))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })
	return mux
}

func (m *metrics) setWindows(one, five window.Counts, s window.Score, now time.Time) {
	for w, c := range map[string]window.Counts{"1m": one, "5m": five} {
		m.requests.WithLabelValues(w).Set(float64(c.Requests))
		m.flagged.WithLabelValues(w).Set(float64(c.Flagged))
		m.failedLogins.WithLabelValues(w).Set(float64(c.FailedLogins))
	}
	m.p.WithLabelValues("1m").Set(s.OneMinute)
	m.p.WithLabelValues("5m").Set(s.FiveMinutes)
	m.lastScore.Set(float64(now.Unix()))
}

func (m *metrics) scored(e window.Event) {
	m.scoredTotal.Inc()
	if e.Flagged {
		m.flaggedTotal.Inc()
	}
	if e.FailedLogin {
		m.failedTotal.Inc()
	}
}

func (m *metrics) dropped(n int)             { m.droppedTotal.Add(float64(n)) }
func (m *metrics) modelError()               { m.modelErrors.Inc() }
func (m *metrics) modelCall(d time.Duration) { m.modelSeconds.Observe(d.Seconds()) }
func (m *metrics) badLine()                  { m.badLines.Inc() }
func (m *metrics) setStreams(n int)          { m.streams.Set(float64(n)) }
