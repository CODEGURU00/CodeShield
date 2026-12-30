import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { SeverityBadge, StatusBadge } from "@/components/ui/badge";
import { Alert, EmptyState } from "@/components/ui/feedback";
import { formatBytes, formatDuration, humanizeStatus, severityRank, shortHash } from "@/lib/utils";

describe("UI primitives", () => {
  it("renders severity badges distinctly", () => {
    render(
      <div>
        <SeverityBadge severity="critical" />
        <SeverityBadge severity="high" />
        <SeverityBadge severity={null} />
      </div>,
    );
    expect(screen.getByText("CRITICAL")).toBeInTheDocument();
    expect(screen.getByText("HIGH")).toBeInTheDocument();
    expect(screen.getByText("UNKNOWN")).toBeInTheDocument();
  });

  it("humanizes status badges", () => {
    render(<StatusBadge status="ready_for_review" />);
    expect(screen.getByText("Ready For Review")).toBeInTheDocument();
  });

  it("renders honest empty states and alerts", () => {
    render(
      <>
        <EmptyState title="No findings" description="Run a scan first." />
        <Alert variant="warning" title="Deterministic mode">
          No LLM API key configured.
        </Alert>
      </>,
    );
    expect(screen.getByText("No findings")).toBeInTheDocument();
    expect(screen.getByText("Deterministic mode")).toBeInTheDocument();
  });
});

describe("utility helpers", () => {
  it("formats sizes, durations, hashes, and severities", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(2048)).toBe("2.0 KB");
    expect(formatDuration(450)).toBe("450 ms");
    expect(formatDuration(2500)).toBe("2.5 s");
    expect(shortHash("abcdef1234567890", 6)).toBe("abcdef");
    expect(humanizeStatus("pull_request_opened")).toBe("Pull Request Opened");
    expect(severityRank("critical")).toBeGreaterThan(severityRank("high"));
    expect(severityRank("high")).toBeGreaterThan(severityRank("medium"));
    expect(severityRank("medium")).toBeGreaterThan(severityRank("low"));
  });
});
