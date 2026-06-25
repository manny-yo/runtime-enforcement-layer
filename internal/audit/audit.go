package audit

import (
	"context"
	"fmt"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/stdout/stdouttrace"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.24.0"
	"go.opentelemetry.io/otel/trace"

	"github.com/remit-platform/runtime-enforcement-layer/internal/action"
)

type DecisionRecord struct {
	Decision        string
	PolicyVersion   string
	PassportVersion string
	RiskScore       float64
	Executed        bool
	EventID         string
}

type Auditor struct {
	tracer trace.Tracer
}

func NewAuditor(serviceName string) (*Auditor, error) {
	exporter, err := stdouttrace.New(stdouttrace.WithPrettyPrint())
	if err != nil {
		return &Auditor{tracer: otel.Tracer(serviceName)}, nil
	}
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exporter),
		sdktrace.WithResource(resource.NewWithAttributes(
			semconv.SchemaURL,
			semconv.ServiceName(serviceName),
		)),
	)
	otel.SetTracerProvider(tp)
	return &Auditor{tracer: tp.Tracer(serviceName)}, nil
}

func (a *Auditor) StartSpan(ctx context.Context, act action.Action, actionID string) (context.Context, trace.Span) {
	ctx, span := a.tracer.Start(ctx, "remit.enforce")
	span.SetAttributes(
		attribute.String("remit.action_id", actionID),
		attribute.String("remit.tool", act.Tool),
		attribute.String("remit.operation", act.Operation),
		attribute.String("remit.resource", act.Resource),
	)
	return ctx, span
}

func (a *Auditor) RecordDecision(ctx context.Context, act action.Action, record DecisionRecord) {
	span := trace.SpanFromContext(ctx)
	span.SetAttributes(
		attribute.String("remit.decision", record.Decision),
		attribute.String("remit.policy_version", record.PolicyVersion),
		attribute.String("remit.passport_version", record.PassportVersion),
		attribute.Float64("remit.risk_score", record.RiskScore),
		attribute.Bool("remit.executed", record.Executed),
	)
	if record.EventID != "" {
		span.SetAttributes(attribute.String("remit.event_id", record.EventID))
	}
	span.AddEvent(fmt.Sprintf("decision:%s tool:%s", record.Decision, act.Tool))
}
