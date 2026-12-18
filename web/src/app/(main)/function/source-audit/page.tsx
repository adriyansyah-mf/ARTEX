"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter } from "next/navigation";

import { useQuery } from "@tanstack/react-query";
import { Bot, FileCode2, GitBranch, Loader2Icon, PaperclipIcon, PlayIcon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { ReadErrorNotice } from "@/components/read-error-notice";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import { queryKeys } from "@/lib/query/keys";
import type { ChatAttachment } from "@/lib/types";

// The preset white-box reviewer (agent/preset_agents.go); it carries the codeaudit skill.
const DEFAULT_AGENT = "code_reviewer";
// Conversations started here are titled with this prefix so the list below can find them.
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

// auditBrief is the first message the agent receives. It is written in English
// because the agent prompts are English; the operator sees it in the chat.
function auditBrief(mode: SourceMode, repo: string, ref: string, focus: string, files: ChatAttachment[]): string {
  const lines = ["Run a white-box source audit. Load the codeaudit skill with the Skill tool and follow it."];
  if (mode === "repo") {
    lines.push(`Source: clone ${repo.trim()} with git clone --depth 1${ref.trim() ? ` --branch ${ref.trim()}` : ""}.`);
  } else {
    lines.push(`Source: the attached files (${files.map((f) => f.name).join(", ")}). Extract archives first.`);
  }
  if (focus.trim()) lines.push(`Focus: ${focus.trim()}`);
  lines.push("Do not run the reviewed code, its build scripts or install hooks unless I ask.");
  return lines.join("\n");
}

export default function SourceAuditPage() {
  const router = useRouter();
  const agentsQuery = useQuery({ queryKey: queryKeys.agents(), queryFn: api.agents });
  const convQuery = useQuery({ queryKey: ["conversations", "source-audit"], queryFn: api.conversations });

  const agents = agentsQuery.data ?? [];
  const [agentKey, setAgentKey] = React.useState("");
  const [mode, setMode] = React.useState<SourceMode>("repo");
  const [repo, setRepo] = React.useState("");
  const [ref, setRef] = React.useState("");
  const [focus, setFocus] = React.useState("");
  const [files, setFiles] = React.useState<File[]>([]);
  const [starting, setStarting] = React.useState(false);
  const fileInput = React.useRef<HTMLInputElement>(null);

  // Default to the code reviewer once the agent list arrives (it may have been deleted).
  React.useEffect(() => {
    if (agentKey || agents.length === 0) return;
    setAgentKey(agents.some((a) => a.key === DEFAULT_AGENT) ? DEFAULT_AGENT : agents[0].key);
  }, [agents, agentKey]);

  const audits = (convQuery.data ?? [])
    .filter((c) => c.title.startsWith(TITLE_PREFIX))
    .sort((a, b) => b.updated_at.localeCompare(a.updated_at));

  const sourceOk = mode === "repo" ? validRepo(repo) : files.length > 0;
  const canStart = !!agentKey && sourceOk && !starting;

  async function start() {
    if (!canStart) return;
    setStarting(true);
    try {
      let name = repoName(repo);
      if (mode === "upload") name = files.length === 1 ? files[0].name : `${files.length} files`;
      const conv = await api.createConversation(agentKey, `${TITLE_PREFIX}${name}`);
      let attachments: ChatAttachment[] = [];
      if (mode === "upload") attachments = (await api.chatUpload("session", `conv-${conv.id}`, files)).attachments;
      await api.sendConversationMessage(
        conv.id,
        auditBrief(mode, repo, ref, focus, attachments),
        attachments.length ? attachments : undefined,
      );
      router.push(`/chat?c=${conv.id}`);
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
          {t("White-box review of a repository or uploaded source code by an agent with the codeaudit skill.")}
        </p>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t("New source audit")}</CardTitle>
          <CardDescription>
            {t("The agent clones or unpacks the code in its sandbox and does not run it unless you ask.")}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {agentsQuery.error && (
            <ReadErrorNotice error={agentsQuery.error} onRetry={() => void agentsQuery.refetch()} />
          )}
          <div className="flex flex-col gap-2">
            <Label>{t("Agent")}</Label>
            <Select value={agentKey} onValueChange={setAgentKey}>
              <SelectTrigger className="w-full sm:w-72">
                <SelectValue placeholder={t("Select an agent…")} />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  {agents.map((a) => (
                    <SelectItem key={a.key} value={a.key}>
                      <span className="flex items-center gap-2">
                        <Bot className="size-3.5" />
                        {a.name}
                      </span>
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
          </div>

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
          {convQuery.error && <ReadErrorNotice error={convQuery.error} onRetry={() => void convQuery.refetch()} />}
          {audits.length === 0 ? (
            <p className="text-muted-foreground text-sm">{t("No source audits yet.")}</p>
          ) : (
            <ul className="divide-y">
              {audits.map((c) => (
                <li key={c.id} className="flex items-center justify-between gap-3 py-2">
                  <Link href={`/chat?c=${c.id}`} className="min-w-0 truncate font-medium text-sm hover:underline">
                    {c.title.slice(TITLE_PREFIX.length)}
                  </Link>
                  <span className="flex shrink-0 items-center gap-2 text-muted-foreground text-xs">
                    {c.running && <Badge variant="outline">{t("Running")}</Badge>}
                    {formatShortDateTime(c.updated_at)}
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
