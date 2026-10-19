import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { DialogProvider, useDialogs } from "@/components/dialogs";
import { latLon, spherePoints, webglAvailable } from "@/components/HeroScene";
import { ThemeToggle } from "@/components/ThemeToggle";
import { ToastProvider, useToast } from "@/components/toast";
import { Badge, Empty, Stat } from "@/components/ui";

function Harness() {
  const { confirm, ask } = useDialogs();
  const [out, setOut] = useState("none");
  return (
    <>
      <button onClick={() => void confirm({ title: "Delete it?", description: "Gone for good.", confirmLabel: "Delete", danger: true }).then((ok) => setOut(`confirm:${ok}`))}>open confirm</button>
      <button onClick={() => void ask({ title: "Why?", input: { label: "Reason" }, confirmLabel: "Send" }).then((r) => setOut(`ask:${r.ok}:${r.value}`))}>open ask</button>
      <p data-testid="out">{out}</p>
    </>
  );
}

describe("dialogs", () => {
  it("confirm resolves true on confirm, false on cancel and on Escape, and labels the dialog", async () => {
    const user = userEvent.setup();
    render(
      <DialogProvider>
        <Harness />
      </DialogProvider>,
    );
    await user.click(screen.getByText("open confirm"));
    const dialog = await screen.findByRole("dialog", { name: "Delete it?" });
    expect(dialog.getAttribute("aria-modal")).toBe("true");
    expect(document.body.classList.contains("scroll-locked")).toBe(true);
    await user.click(screen.getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(screen.getByTestId("out").textContent).toBe("confirm:true"));
    await waitFor(() => expect(document.body.classList.contains("scroll-locked")).toBe(false));

    await user.click(screen.getByText("open confirm"));
    await user.click(await screen.findByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.getByTestId("out").textContent).toBe("confirm:false"));

    await user.click(screen.getByText("open confirm"));
    await screen.findByRole("dialog");
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.getByTestId("out").textContent).toBe("confirm:false"));
  });

  it("ask returns the trimmed text and nothing when cancelled", async () => {
    const user = userEvent.setup();
    render(
      <DialogProvider>
        <Harness />
      </DialogProvider>,
    );
    await user.click(screen.getByText("open ask"));
    await user.type(await screen.findByLabelText("Reason"), "  CDN sets it  ");
    await user.click(screen.getByRole("button", { name: "Send" }));
    await waitFor(() => expect(screen.getByTestId("out").textContent).toBe("ask:true:CDN sets it"));

    await user.click(screen.getByText("open ask"));
    await user.type(await screen.findByLabelText("Reason"), "secret");
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.getByTestId("out").textContent).toBe("ask:false:"));
  });
});

describe("toasts", () => {
  it("shows a message with a dismiss button", async () => {
    function Pusher() {
      const t = useToast();
      return <button onClick={() => t.push({ title: "Saved", description: "All good" })}>push</button>;
    }
    const user = userEvent.setup();
    render(
      <ToastProvider>
        <Pusher />
      </ToastProvider>,
    );
    await user.click(screen.getByText("push"));
    expect(await screen.findByText("Saved")).toBeTruthy();
    expect(screen.getByText("All good")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Dismiss" })).toBeTruthy();
  });
});

describe("theme toggle", () => {
  beforeEach(() => {
    localStorage.clear();
    document.documentElement.removeAttribute("data-theme");
  });
  afterEach(() => localStorage.clear());

  it("applies and remembers the chosen theme, and forgets it for System", async () => {
    const user = userEvent.setup();
    render(<ThemeToggle />);
    await user.click(screen.getByRole("button", { name: "Change theme" }));
    await user.click(await screen.findByRole("menuitem", { name: /Dark/ }));
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
    expect(localStorage.getItem("vel-theme")).toBe("dark");

    await user.click(screen.getByRole("button", { name: "Change theme" }));
    await user.click(await screen.findByRole("menuitem", { name: /Light/ }));
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");

    await user.click(screen.getByRole("button", { name: "Change theme" }));
    await user.click(await screen.findByRole("menuitem", { name: /System/ }));
    expect(localStorage.getItem("vel-theme")).toBeNull();
    expect(document.documentElement.getAttribute("data-theme")).toBe("light"); // matchMedia is stubbed to "no dark preference"
  });
});

describe("hero scene helpers", () => {
  it("places points on the sphere and reports no WebGL in jsdom", () => {
    expect(latLon(0, 0, 2).length()).toBeCloseTo(2, 6);
    expect(latLon(51.5, -0.1, 1.6).length()).toBeCloseTo(1.6, 6);
    const pts = spherePoints(200, 1.6);
    expect(pts.length).toBe(600);
    for (let i = 0; i < pts.length; i += 3) expect(Math.hypot(pts[i]!, pts[i + 1]!, pts[i + 2]!)).toBeCloseTo(1.6, 6);
    expect(webglAvailable()).toBe(false);
  });
});

describe("ui kit", () => {
  it("renders stats, badges with a text label and an empty state", () => {
    render(
      <>
        <Stat label="Up" value={3} note="confirmed" />
        <Badge tone="green" dot>
          up
        </Badge>
        <Empty>Nothing here yet.</Empty>
      </>,
    );
    expect(screen.getByText("Up")).toBeTruthy();
    expect(screen.getByText("3")).toBeTruthy();
    expect(screen.getByText("up")).toBeTruthy(); // state is text, not colour alone
    expect(screen.getByText("Nothing here yet.")).toBeTruthy();
  });
});
