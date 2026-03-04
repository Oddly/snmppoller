package metrics

import "github.com/prometheus/client_golang/prometheus"

var (
	Devices = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "snmppoller_devices",
		Help: "Number of devices by state.",
	}, []string{"state"})

	PollDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "snmppoller_poll_duration_seconds",
		Help:    "Time spent polling a device.",
		Buckets: []float64{0.5, 1, 2, 5, 10, 30, 60},
	}, []string{"target", "profile"})

	PollErrors = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "snmppoller_poll_errors_total",
		Help: "Total poll failures by target.",
	}, []string{"target"})

	MetricsEmitted = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "snmppoller_poll_metrics_emitted",
		Help: "Metrics sent per data stream.",
	}, []string{"target", "dataset"})

	OTLPExports = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "snmppoller_otlp_exports_total",
		Help: "OTLP export outcomes.",
	}, []string{"result"})

	Up = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "snmppoller_up",
		Help: "Always 1 when the poller is running.",
	})
)

func init() {
	prometheus.MustRegister(Devices, PollDuration, PollErrors, MetricsEmitted, OTLPExports, Up)
	Up.Set(1)
}
