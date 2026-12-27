import { describe, expect, it, vi } from "vitest";
import "./index";
import type { HaSentinelPanel } from "./index";

describe("ha-sentinel-panel", () => {
  it("renders HA topbar, adaptive nav, and stats", async () => {
    const el = document.createElement("ha-sentinel-panel") as HaSentinelPanel;
    const callWS = vi.fn().mockResolvedValue({
      instance_id: "test-inst",
      profiles: ["default"],
      stats: { pending_drafts: 2, submitted: 5, suppressed: 1, security_findings: 0, analytics_reports: 3 },
      drafts: [],
      security_findings: [],
      ecosystem: [],
      learned_rules: [],
    });
    el.hass = { callWS, callService: vi.fn() };
    document.body.appendChild(el);
    await new Promise((r) => setTimeout(r, 30));
    await el.updateComplete;

    const root = el.shadowRoot!;
    expect(root.querySelector(".ha-topbar-title")?.textContent).toContain("HA Sentinel");
    expect(root.querySelector('button[aria-label="Toggle Home Assistant sidebar"]')).toBeTruthy();
    expect(root.querySelector('button[aria-label="Back to Home Assistant"]')).toBeTruthy();
    expect(root.querySelector(".ha-nav-strip")?.querySelectorAll("button").length).toBe(4);
    expect(root.querySelector(".stat .v")?.textContent).toBe("2");

    el.remove();
  });

  it("renders report-issue-tab, loads modern YAML forms, and previews an issue", async () => {
    const el = document.createElement("ha-sentinel-panel") as HaSentinelPanel;
    const callWS = vi.fn().mockImplementation(async (msg: { type: string }) => {
      if (msg.type === "ha_sentinel/snapshot") {
        return {
          instance_id: "test-inst",
          profiles: ["default"],
          stats: { pending_drafts: 0, submitted: 0, suppressed: 0, security_findings: 0, analytics_reports: 0 },
          drafts: [],
          security_findings: [],
          targets: [
            {
              target_key: "integration:aegisbot",
              name: "AegisBot",
              short_name: "aegisbot",
              domain: "aegisbot",
              kind: "integration",
              repo: "FaserF/ha-aegisbot",
              version: "1.2.3",
              channel: "stable",
              enabled: true,
            },
          ],
          options: { dry_run: false, require_approval: true, strict_entropy_guard: true, security_scan_enabled: true, min_severity: "ERROR", sidebar_panel: true },
        };
      }
      if (msg.type === "ha_sentinel/get_issue_forms") {
        return {
          target: { target_key: "integration:aegisbot", name: "AegisBot", short_name: "aegisbot", domain: "aegisbot", kind: "integration", repo: "FaserF/ha-aegisbot", version: "1.2.3", channel: "stable", enabled: true },
          has_modern_forms: true,
          forms: [
            {
              path: ".github/ISSUE_TEMPLATE/bug_report.yml",
              name: "Bug Report",
              description: "Report a bug",
              title: "[Bug]: ",
              labels: ["bug"],
              fields: [
                { id: "version", type: "input", label: "Version", description: "", placeholder: "", required: true, render: "", value: "1.2.3" },
                { id: "what_happened", type: "textarea", label: "What happened?", description: "", placeholder: "", required: true, render: "", value: "" },
              ],
            },
          ],
        };
      }
      if (msg.type === "ha_sentinel/preview_manual_issue") {
        return {
          repo: "FaserF/ha-aegisbot",
          title: "[Bug]: Crash on startup",
          body: "### Version\n\n1.2.3\n\n### What happened?\n\nBoom",
          labels: ["bug"],
          replacements_count: 1,
          leak_guard_passed: true,
          leak_guard_reasons: [],
          similar_issues: [],
        };
      }
      return { ok: true };
    });
    el.hass = { callWS, callService: vi.fn() };
    document.body.appendChild(el);
    await new Promise((r) => setTimeout(r, 30));
    await el.updateComplete;

    const navBtns = Array.from(el.shadowRoot!.querySelectorAll(".ha-nav-strip button")) as HTMLButtonElement[];
    navBtns[1].click();
    await el.updateComplete;

    const reportTab = el.shadowRoot!.querySelector("ha-sentinel-report-tab") as HTMLElement;
    expect(reportTab).toBeTruthy();
    await (reportTab as unknown as { updateComplete: Promise<boolean> }).updateComplete;

    const select = reportTab.shadowRoot!.querySelector("select") as HTMLSelectElement;
    select.value = "integration:aegisbot";
    select.dispatchEvent(new Event("change"));
    await new Promise((r) => setTimeout(r, 30));
    await (reportTab as unknown as { updateComplete: Promise<boolean> }).updateComplete;

    expect(callWS).toHaveBeenCalledWith({ type: "ha_sentinel/get_issue_forms", target_key: "integration:aegisbot" });
    expect(reportTab.shadowRoot!.textContent).toContain("What happened?");

    el.remove();
  });
});
