import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import type { ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";

vi.mock("next/head", () => ({ default: ({ children }: { children: ReactNode }) => <>{children}</> }));

import Verify from "@/pages/verify";

const golden = readFileSync(resolve(process.cwd(), "../pkg/auditlog/testdata/bundle_vector.json"), "utf8");

async function paste(text: string) {
  const user = userEvent.setup();
  render(<Verify />);
  // userEvent treats "{" as a key descriptor, so set the value directly.
  const box = screen.getByLabelText("Bundle JSON") as HTMLTextAreaElement;
  await user.click(box);
  await user.paste(text);
  await user.click(screen.getByRole("button", { name: "Verify" }));
}

describe("public verify page", () => {
  it("accepts a genuine bundle without any network access", async () => {
    const fetchSpy = vi.fn();
    vi.stubGlobal("fetch", fetchSpy);
    await paste(golden);
    await waitFor(() => expect(screen.getByText(/exactly as it was when its batch was built/)).toBeTruthy());
    expect(screen.getAllByText("ok").length).toBe(2);
    expect(fetchSpy).not.toHaveBeenCalled(); // the bundle is checked locally, never uploaded
    vi.unstubAllGlobals();
  });

  it("flags an altered entry", async () => {
    await paste(golden.replace("monitor.create", "monitor.delete"));
    await waitFor(() => expect(screen.getByText(/Verification failed/)).toBeTruthy());
  });

  it("explains input that is not a bundle", async () => {
    await paste("hello");
    await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("not valid JSON"));
  });
});
