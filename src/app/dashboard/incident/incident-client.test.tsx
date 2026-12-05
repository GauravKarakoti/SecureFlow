/**
 * @vitest-environment jsdom
 */
import "@testing-library/jest-dom/vitest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import React from "react";
import IncidentClient from "./incident-client";

const ACTION = {
  action: "LOCKDOWN",
  target: "Main_Campus",
  confidence: 0.9,
  sourceInputs: ["text"],
  metadata: {},
};

const fetchMock = vi.fn();
const start = vi.fn();

class FakeAudioContext {
  destination = {};
  resume = vi.fn(async () => {});
  close = vi.fn(async () => {});
  decodeAudioData = vi.fn(async () => ({}));
  createBufferSource = () => ({ connect: vi.fn(), start, stop: vi.fn() });
}

function intakeThenVoice(voiceOk: boolean) {
  fetchMock.mockImplementation(async (url: string) =>
    url === "/api/emergency-intake"
      ? { ok: true, json: async () => ({ success: true, action: ACTION }) }
      : { ok: voiceOk, arrayBuffer: async () => new ArrayBuffer(8) },
  );
}

function submitText(value: string) {
  fireEvent.change(screen.getByLabelText("Text logs"), { target: { value } });
  fireEvent.click(screen.getByRole("button", { name: "Analyze incident" }));
}

describe("IncidentClient (#1818)", () => {
  beforeEach(() => {
    vi.stubGlobal("fetch", fetchMock);
    vi.stubGlobal("AudioContext", FakeAudioContext);
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    fetchMock.mockReset();
    start.mockReset();
  });

  it("asks for input before calling the API", () => {
    render(<IncidentClient />);

    fireEvent.click(screen.getByRole("button", { name: "Analyze incident" }));

    expect(screen.getByRole("alert")).toHaveTextContent("Add some text");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("attaches dropped files, rejects unsupported ones, and removes them", async () => {
    render(<IncidentClient />);

    fireEvent.drop(screen.getByTestId("dropzone"), {
      dataTransfer: {
        files: [
          new File(["x"], "scene.png", { type: "image/png" }),
          new File(["x"], "run.exe", { type: "application/x-msdownload" }),
        ],
      },
    });

    await waitFor(() =>
      expect(screen.getByRole("status")).toHaveTextContent("run.exe is not a supported file type."),
    );
    fireEvent.click(screen.getByRole("button", { name: "Remove image scene.png" }));
    expect(screen.queryByText("Image: scene.png")).not.toBeInTheDocument();
  });

  it("shows the action, focuses it, and reads it aloud", async () => {
    intakeThenVoice(true);
    render(<IncidentClient />);

    submitText("smoke near block C");

    const heading = await screen.findByRole("heading", { name: "LOCKDOWN: Main_Campus" });
    await waitFor(() => expect(heading).toHaveFocus());
    await waitFor(() => expect(start).toHaveBeenCalledTimes(1));
    expect(fetchMock.mock.calls[1][0]).toBe("/api/emergency-intake/voice");
  });

  it("does not request audio when read aloud is off", async () => {
    intakeThenVoice(true);
    render(<IncidentClient />);

    fireEvent.click(screen.getByLabelText("Read the result aloud"));
    submitText("smoke near block C");

    await screen.findByRole("heading", { name: "LOCKDOWN: Main_Campus" });
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("keeps the written result when voice is unavailable", async () => {
    intakeThenVoice(false);
    render(<IncidentClient />);

    submitText("smoke near block C");

    expect(await screen.findByText(/Voice readout is unavailable/)).toBeInTheDocument();
    expect(screen.getByText(/Confidence: 90 percent\./)).toBeInTheDocument();
  });

  it("reports an intake error", async () => {
    fetchMock.mockResolvedValue({
      ok: false,
      status: 429,
      json: async () => ({ message: "Rate limit exceeded" }),
    });
    render(<IncidentClient />);

    submitText("smoke near block C");

    expect(await screen.findByRole("alert")).toHaveTextContent("Rate limit exceeded");
  });
});
