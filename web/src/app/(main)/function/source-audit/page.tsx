"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter } from "next/navigation";

import { useQuery } from "@tanstack/react-query";
import { FileCode2, GitBranch, Loader2Icon, PaperclipIcon, PlayIcon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { ReadErrorNotice } from "@/components/read-error-notice";
import { TaskLLMProfileChain } from "@/components/task-llm-profile-chain";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import { queryKeys } from "@/lib/query/keys";
import type { ChatAttachment } from "@/lib/types";

// Tasks started here are named with this prefix so the list below can find them.
const TITLE_PREFIX = "Source audit: ";

type SourceMode = "repo" | "upload";

// validRepo accepts an absolute http(s) URL or an scp-style git address (git@host:org/repo).
function validRepo(raw: string): boolean {
  const v = raw.trim();
  if (!v || /\s/.test(v)) return false;
  if (/^[\w.-]+@[\w.-]+:[\w./~-]+$/.test(v)) return true;
  try {
    const u = new URL(v);
    return u.protocol === "https:" || u.protocol === "http:";
  } catch {
    return false;
  }
}

function repoName(raw: string): string {
  const v = raw
    .trim()
    .replace(/\/+$/, "")
    .replace(/\.git$/, "");
  return v.split(/[/:]/).pop() || v;
}

function newDraftId(): string {
  // crypto.randomUUID only exists in secure contexts; the panel is often reached over plain http.
  return globalThis.crypto?.randomUUID?.() ?? `d${Date.now().toString(36)}${Math.random().toString(36).slice(2, 10)}`;
}

// The task description and goal are what the planner, main agent and workers read.
// They are English because the agent prompts are English; the operator sees them on the task.
function auditDescription(mode: SourceMode, repo: string, ref: string, focus: string, files: ChatAttachment[]): string {
  const lines = ["White-box source code audit. The scope is the source code below only: there are no live targets."];
  if (mode === "repo") {
    lines.push(
      `Source: the git repository ${repo.trim()}${ref.trim() ? ` (branch or tag ${ref.trim()})` : ""}. Clone it with git clone --depth 1${ref.trim() ? ` --branch ${ref.trim()}` : ""} into the task workspace once and share that checkout.`,
    );
  } else {
    lines.push("Source: these uploaded files (extract archives first):");
    for (const f of files) lines.push(`- ${f.abs ?? f.path}`);
  }
  if (focus.trim()) lines.push(`Focus: ${focus.trim()}`);
  lines.push(
    "Do not scan, probe or attack any host, and do not run the reviewed code, its build scripts or install hooks.",
  );
  return lines.join("\n");
}

// The server's goal gate wants a live target or the literal [targetless] marker; a
// source audit has no live target, so the goal carries the marker and names the code instead.
function auditGoal(mode: SourceMode, repo: string, files: ChatAttachment[]): string {
  const source =
    mode === "repo"
      ? `the repository ${repo.trim()}`
      : `the uploaded files ${files.map((f) => f.abs ?? f.path).join(", ")}`;
  return (
    `[targetless] Find exploitable vulnerabilities in the source code of ${source}. Load the codeaudit skill with ` +
    "the Skill tool and follow it (gsc-sast for a static-analysis pass, third-party-code-review before touching any " +
    "dependency code). Split the work by component or vulnerability class. Record each confirmed issue as a finding " +
    "with the file and line, the data flow from the untrusted source to the sink, and why it is exploitable. Drop " +
    "issues you cannot trace end to end."
  );
}

const STATUS_VARIANT: Record<string, "default" | "secondary" | "outline" | "destructive"> = {
  running: "default",
  queued: "secondary",
  paused: "outline",
  failed: "destructive",
  timeout: "destructive",
};

export default function SourceAuditPage() {
  const router = useRouter();
  const profilesQuery = useQuery({ queryKey: queryKeys.llmProfiles(), queryFn: api.llmProfiles });
  const tasksQuery = useQuery({
    queryKey: ["tasks", "source-audit"],
    queryFn: () => api.tasks(),
    refetchInterval: 15000,
  });

  const [mode, setMode] = React.useState<SourceMode>("repo");
  const [repo, setRepo] = React.useState("");
  const [ref, setRef] = React.useState("");
  const [focus, setFocus] = React.useState("");
  const [files, setFiles] = React.useState<File[]>([]);
  const [profileIds, setProfileIds] = React.useState<string[]>([]);
  const [rotate, setRotate] = React.useState(false);
  const [timeoutMin, setTimeoutMin] = React.useState("");
  const [starting, setStarting] = React.useState(false);
  const fileInput = React.useRef<HTMLInputElement>(null);

  const audits = (tasksQuery.data?.tasks ?? [])
    .filter((task) => (task.name ?? "").startsWith(TITLE_PREFIX))
    .sort((a, b) => b.created_at.localeCompare(a.created_at));

  const sourceOk = mode === "repo" ? validRepo(repo) : files.length > 0;
  const canStart = sourceOk && !starting;

  async function start() {
    if (!canStart) return;
    setStarting(true);
    try {
      let name = repoName(repo);
      let attachments: ChatAttachment[] = [];
      if (mode === "upload") {
        name = files.length === 1 ? files[0].name : `${files.length} files`;
        attachments = (await api.chatUpload("staging", newDraftId(), files)).attachments;
      }
      const task = await api.createTask({
        name: `${TITLE_PREFIX}${name}`,
        description: auditDescription(mode, repo, ref, focus, attachments),
        goal: auditGoal(mode, repo, attachments),
        llmProfileIds: profileIds.map(Number),
        llmRotate: rotate,
        timeoutSeconds: Math.max(0, Math.floor(Number(timeoutMin) || 0)) * 60,
        // No network assets: coverage and the target gate have nothing to act on.
        coverageEnabled: false,
        targetGate: false,
        turbo: false,
      });
      router.push(`/function/tasks/detail?id=${encodeURIComponent(task.id)}`);
    } catch (e) {
      toast.error(t("Could not start the audit: {error}", { error: (e as Error).message }));
      setStarting(false);
    }
  }

  return (
    <div className="flex flex-col gap-4 md:gap-6">
      <div>
        <h1 className="flex items-center gap-2 font-semibold text-xl">
          <FileCode2 className="size-5" />
          {t("Source Audit")}
        </h1>
        <p className="text-muted-foreground text-sm">
          {t(
            "Autonomous white-box review of a repository or uploaded source code. It runs as a task: the planner splits the work and the workers audit in parallel.",
          )}
        </p>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t("New source audit")}</CardTitle>
          <CardDescription>
            {t("The agents clone or unpack the code in the sandbox and do not run it or touch any host.")}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <ToggleGroup
            type="single"
            variant="outline"
            value={mode}
            onValueChange={(v) => v && setMode(v as SourceMode)}
            className="w-fit"
          >
            <ToggleGroupItem value="repo" className="px-3">
              <GitBranch className="size-4" />
              {t("Repository URL")}
            </ToggleGroupItem>
            <ToggleGroupItem value="upload" className="px-3">
              <PaperclipIcon className="size-4" />
              {t("Upload files")}
            </ToggleGroupItem>
          </ToggleGroup>

          {mode === "repo" ? (
            <div className="grid gap-4 sm:grid-cols-[1fr_12rem]">
              <div className="flex flex-col gap-2">
                <Label htmlFor="sa-repo">{t("Repository URL")}</Label>
                <Input
                  id="sa-repo"
                  value={repo}
                  onChange={(e) => setRepo(e.target.value)}
                  placeholder="https://github.com/org/repo"
                  aria-invalid={repo.trim() !== "" && !validRepo(repo)}
                />
              </div>
              <div className="flex flex-col gap-2">
                <Label htmlFor="sa-ref">{t("Branch or tag (optional)")}</Label>
                <Input id="sa-ref" value={ref} onChange={(e) => setRef(e.target.value)} placeholder="main" />
              </div>
            </div>
          ) : (
            <div className="flex flex-col gap-2">
              <input
                ref={fileInput}
                type="file"
                multiple
                className="hidden"
                onChange={(e) => {
                  const picked = Array.from(e.target.files ?? []);
                  setFiles((prev) => [...prev, ...picked]);
                  e.target.value = "";
                }}
              />
              <Button variant="outline" className="w-fit" onClick={() => fileInput.current?.click()}>
                <PaperclipIcon className="size-4" />
                {t("Choose files (a .zip or .tar.gz works)")}
              </Button>
              {files.length > 0 && (
                <div className="flex flex-wrap gap-2">
                  {files.map((f, i) => (
                    <Badge key={`${f.name}-${f.size}-${f.lastModified}`} variant="secondary" className="gap-1">
                      {f.name}
                      <button
                        type="button"
                        aria-label={t("Remove")}
                        onClick={() => setFiles((prev) => prev.filter((_, j) => j !== i))}
                      >
                        <XIcon className="size-3" />
                      </button>
                    </Badge>
                  ))}
                </div>
              )}
            </div>
          )}

          <div className="flex flex-col gap-2">
            <Label htmlFor="sa-focus">{t("Focus (optional)")}</Label>
            <Textarea
              id="sa-focus"
              value={focus}
              onChange={(e) => setFocus(e.target.value)}
              rows={3}
              placeholder={t("For example: authentication, file upload handlers, the /api/admin routes")}
            />
          </div>

          <div className="flex flex-col gap-2">
            <Label htmlFor="sa-llm">{t("LLM config chain")}</Label>
            {profilesQuery.error && (
              <ReadErrorNotice error={profilesQuery.error} onRetry={() => void profilesQuery.refetch()} />
            )}
            <TaskLLMProfileChain
              profiles={profilesQuery.data ?? []}
              value={profileIds}
              onValueChange={setProfileIds}
              rotate={rotate}
              onRotateChange={setRotate}
              inputId="sa-llm"
            />
          </div>

          <div className="flex flex-col gap-2">
            <Label htmlFor="sa-timeout">{t("Time limit in minutes (optional)")}</Label>
            <Input
              id="sa-timeout"
              type="number"
              min={0}
              className="w-full sm:w-40"
              value={timeoutMin}
              onChange={(e) => setTimeoutMin(e.target.value)}
              placeholder="0"
            />
          </div>

          <Button className="w-fit" disabled={!canStart} onClick={start}>
            {starting ? <Loader2Icon className="size-4 animate-spin" /> : <PlayIcon className="size-4" />}
            {t("Start audit")}
          </Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("Previous audits")}</CardTitle>
        </CardHeader>
        <CardContent>
          {tasksQuery.error && <ReadErrorNotice error={tasksQuery.error} onRetry={() => void tasksQuery.refetch()} />}
          {audits.length === 0 ? (
            <p className="text-muted-foreground text-sm">{t("No source audits yet.")}</p>
          ) : (
            <ul className="divide-y">
              {audits.map((task) => (
                <li key={task.id} className="flex items-center justify-between gap-3 py-2">
                  <Link
                    href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`}
                    className="min-w-0 truncate font-medium text-sm hover:underline"
                  >
                    {(task.name ?? "").slice(TITLE_PREFIX.length)}
                  </Link>
                  <span className="flex shrink-0 items-center gap-2 text-muted-foreground text-xs">
                    <Badge variant={STATUS_VARIANT[task.status] ?? "outline"}>{task.status}</Badge>
                    {formatShortDateTime(task.created_at)}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
