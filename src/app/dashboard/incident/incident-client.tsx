"use client";

import React, { useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";
import type { LifeSavingAction } from "@/lib/emergency-intake/schemas";
import { describeLifeSavingAction } from "@/lib/emergency-intake/speech";
import { ACCEPTED_FILES, MAX_TEXT_CHARS, sortFile } from "./intake-files";
import { useReadout } from "./use-readout";

const FOCUS_RING =
  "focus-visible:outline-none focus-visible:ring-4 focus-visible:ring-yellow-400 focus-visible:ring-offset-2 focus-visible:ring-offset-background";

export default function IncidentClient() {
  const [text, setText] = useState("");
  const [audio, setAudio] = useState<File | null>(null);
  const [image, setImage] = useState<File | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [isSending, setIsSending] = useState(false);
  const [readAloud, setReadAloud] = useState(true);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [action, setAction] = useState<LifeSavingAction | null>(null);
  const picker = useRef<HTMLInputElement>(null);
  const resultHeading = useRef<HTMLHeadingElement>(null);
  const readout = useReadout();

  useEffect(() => {
    if (action) resultHeading.current?.focus();
  }, [action]);

  async function addFiles(files: File[]) {
    const messages: string[] = [];
    for (const sorted of files.map(sortFile)) {
      if (sorted.kind === "rejected") {
        messages.push(sorted.reason);
      } else if (sorted.kind === "log") {
        const content = await sorted.file.text();
        setText((current) =>
          [current, content].filter(Boolean).join("\n").slice(0, MAX_TEXT_CHARS),
        );
        messages.push(`Added log ${sorted.file.name} to the text.`);
      } else {
        (sorted.kind === "audio" ? setAudio : setImage)(sorted.file);
        messages.push(`Attached ${sorted.kind} ${sorted.file.name}.`);
      }
    }
    setNotice(messages.join(" "));
  }

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (isSending) return;
    if (!text.trim() && !audio && !image) {
      setError("Add some text, an audio file, or an image first.");
      return;
    }
    readout.stop();
    if (readAloud) readout.unlock();
    setIsSending(true);
    setError("");
    setNotice("Analyzing the incident.");
    setAction(null);
    const body = new FormData();
    body.set("text", text);
    if (audio) body.set("audio", audio);
    if (image) body.set("image", image);
    try {
      const response = await fetch("/api/emergency-intake", { method: "POST", body });
      const data = await response.json().catch(() => null);
      if (!response.ok || !data?.action) {
        throw new Error(data?.message || `Intake failed with status ${response.status}.`);
      }
      setAction(data.action);
      setNotice("Result ready.");
      if (readAloud) void readout.play(data.action);
    } catch (err) {
      setNotice("");
      setError(err instanceof Error ? err.message : "Intake failed.");
    } finally {
      setIsSending(false);
    }
  }

  const attachments = [
    { label: "Audio", file: audio, clear: () => setAudio(null) },
    { label: "Image", file: image, clear: () => setImage(null) },
  ];

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <header>
        <h1 className="text-2xl font-bold">Incident Intake</h1>
        <p className="text-muted-foreground">
          Send text logs, one audio file and one image. The recommended action is shown and can be
          read aloud.
        </p>
      </header>

      <form onSubmit={submit} className="space-y-4" noValidate>
        <div
          data-testid="dropzone"
          onDragOver={(event) => {
            event.preventDefault();
            setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={(event) => {
            event.preventDefault();
            setIsDragging(false);
            void addFiles(Array.from(event.dataTransfer.files));
          }}
          className={cn(
            "rounded-md border-4 border-dashed p-6 text-center",
            isDragging ? "border-yellow-400 bg-yellow-400/10" : "border-foreground/60",
          )}
        >
          <p id="dropzone-help" className="mb-3">
            Drop images, audio files or text logs here, or choose them.
          </p>
          <Button
            type="button"
            variant="outline"
            aria-describedby="dropzone-help"
            className={FOCUS_RING}
            onClick={() => picker.current?.click()}
          >
            Choose files
          </Button>
          <input
            ref={picker}
            type="file"
            multiple
            accept={ACCEPTED_FILES}
            className="hidden"
            data-testid="file-input"
            onChange={(event) => {
              void addFiles(Array.from(event.target.files ?? []));
              event.target.value = "";
            }}
          />
        </div>

        <ul aria-label="Attached files" className="space-y-2">
          {attachments.map(
            ({ label, file, clear }) =>
              file && (
                <li key={label} className="flex items-center justify-between gap-3">
                  <span className="break-all">
                    {label}: {file.name}
                  </span>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className={FOCUS_RING}
                    aria-label={`Remove ${label.toLowerCase()} ${file.name}`}
                    onClick={() => {
                      clear();
                      setNotice(`Removed ${file.name}.`);
                    }}
                  >
                    Remove
                  </Button>
                </li>
              ),
          )}
        </ul>

        <div className="space-y-1">
          <label htmlFor="incident-text" className="font-semibold">
            Text logs
          </label>
          <Textarea
            id="incident-text"
            rows={8}
            maxLength={MAX_TEXT_CHARS}
            value={text}
            onChange={(event) => setText(event.target.value)}
            className={FOCUS_RING}
          />
        </div>

        <label className="flex items-center gap-2">
          <input
            type="checkbox"
            checked={readAloud}
            onChange={(event) => setReadAloud(event.target.checked)}
            className={cn("h-5 w-5", FOCUS_RING)}
          />
          Read the result aloud
        </label>

        {/* aria-disabled keeps keyboard focus on the button while the request runs. */}
        <Button type="submit" aria-disabled={isSending} className={FOCUS_RING}>
          {isSending ? "Analyzing..." : "Analyze incident"}
        </Button>
      </form>

      <p role="status" className="min-h-6">
        {notice}
      </p>
      {error && (
        <p role="alert" className="rounded-md border-2 border-red-600 p-3 font-semibold">
          {error}
        </p>
      )}

      {action && (
        <section
          aria-labelledby="result-heading"
          className="space-y-3 rounded-md border-4 border-foreground p-4"
        >
          <h2
            id="result-heading"
            ref={resultHeading}
            tabIndex={-1}
            className={cn("text-xl font-bold", FOCUS_RING)}
          >
            {action.action.replace(/_/g, " ")}: {action.target}
          </h2>
          <p>{describeLifeSavingAction(action)}</p>
          <div className="flex flex-wrap gap-3">
            <Button type="button" className={FOCUS_RING} onClick={() => void readout.play(action)}>
              Play readout
            </Button>
            <Button
              type="button"
              variant="outline"
              className={FOCUS_RING}
              disabled={readout.state === "idle" || readout.state === "unavailable"}
              onClick={readout.stop}
            >
              Stop readout
            </Button>
          </div>
          {readout.state === "unavailable" && (
            <p role="alert">Voice readout is unavailable. The result is written above.</p>
          )}
          <details>
            <summary className={cn("cursor-pointer", FOCUS_RING)}>Structured JSON</summary>
            <pre className="overflow-x-auto text-sm">{JSON.stringify(action, null, 2)}</pre>
          </details>
        </section>
      )}
    </div>
  );
}
