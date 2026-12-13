package logging

import (
	"context"
	"log/slog"
	"os"

	"go.opentelemetry.io/contrib/bridges/otelslog"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/resource"

	"github.com/gabriel-vasile/ownscale/derrors"
)

// StartOTLP returns a logger that also sends logger's records over
// OTLP/HTTP when OTEL_EXPORTER_OTLP_ENDPOINT or
// OTEL_EXPORTER_OTLP_LOGS_ENDPOINT is set, and logger itself otherwise. The
// exporter reads the other standard OTEL_* variables, such as headers.
// shutdown sends the records still buffered.
func StartOTLP(ctx context.Context, logger *slog.Logger) (_ *slog.Logger, shutdown func(context.Context) error, err error) {
	defer derrors.Wrap(&err, "logging.StartOTLP()")

	if os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") == "" && os.Getenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT") == "" {
		return logger, func(context.Context) error { return nil }, nil
	}
	exp, err := otlploghttp.New(ctx)
	if err != nil {
		return nil, nil, err
	}
	// OTEL_SERVICE_NAME and OTEL_RESOURCE_ATTRIBUTES override the default
	// name, as for metrics.
	res, err := resource.New(ctx,
		resource.WithAttributes(attribute.String("service.name", "ownscale")),
		resource.WithFromEnv(),
	)
	if err != nil {
		return nil, nil, err
	}
	lp := sdklog.NewLoggerProvider(
		sdklog.WithProcessor(sdklog.NewBatchProcessor(exp)),
		sdklog.WithResource(res),
	)
	local := logger.Handler()
	remote := leveled{
		Handler: otelslog.NewHandler("ownscale", otelslog.WithLoggerProvider(lp)),
		level:   local,
	}
	return slog.New(slog.NewMultiHandler(local, remote)), lp.Shutdown, nil
}

// leveled exports only the records level is enabled for, so OTLP gets the
// same records as the configured OWNSCALE_LOG_LEVEL.
type leveled struct {
	slog.Handler
	level slog.Handler
}

func (h leveled) Enabled(ctx context.Context, l slog.Level) bool {
	return h.level.Enabled(ctx, l)
}

func (h leveled) WithAttrs(attrs []slog.Attr) slog.Handler {
	return leveled{Handler: h.Handler.WithAttrs(attrs), level: h.level}
}

func (h leveled) WithGroup(name string) slog.Handler {
	return leveled{Handler: h.Handler.WithGroup(name), level: h.level}
}
