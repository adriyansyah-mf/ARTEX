"use client";

import * as React from "react";

import Link from "next/link";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BookOpen, BotIcon, ExternalLinkIcon, PlusIcon, SaveIcon, SearchIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { ReadErrorNotice } from "@/components/read-error-notice";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import { refreshQueries, writeQueryData } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import { useReadState } from "@/lib/query/use-fresh-read";
import type { KnowledgeEntry, KnowledgeEntryInput } from "@/lib/types";

// Mirrors the server limits in db/knowledge_base.go.
const MAX_TITLE = 200;
const MAX_CONTENT = 64000;

type Form = { title: string; content: string; tags: string; enabled: boolean; sourceUrl: string };

type AuthorFilter = "all" | "operator" | "agent";

const emptyForm: Form = { title: "", content: "", tags: "", enabled: true, sourceUrl: "" };

function formFrom(entry: KnowledgeEntry): Form {
  return {
    title: entry.title,
    content: entry.content,
    tags: entry.tags.join(", "),
    enabled: entry.enabled,
    sourceUrl: entry.source_url,
  };
}

// validUrl mirrors the server check: empty, or an absolute http(s) URL.
function validUrl(raw: string): boolean {
  const v = raw.trim();
  if (!v) return true;
  try {
    const u = new URL(v);
    return (u.protocol === "http:" || u.protocol === "https:") && !/\s/.test(v);
  } catch {
    return false;
  }
}

function parseTags(raw: string): string[] {
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function matches(entry: KnowledgeEntry, filter: string): boolean {
  const q = filter.trim().toLowerCase();
  if (!q) return true;
  const hay = `${entry.title} ${entry.tags.join(" ")} ${entry.content}`.toLowerCase();
  return q.split(/\s+/).every((tok) => hay.includes(tok));
}

// EntryEditor is the drawer body for creating (entry = null) or editing an entry.
function EntryEditor({
  entry,
  canDelete,
  onSaved,
  onDeleted,
}: {
  entry: KnowledgeEntry | null;
  canDelete: boolean;
  onSaved: (saved: KnowledgeEntry) => void | Promise<void>;
  onDeleted: () => void;
}) {
  const [form, setForm] = React.useState<Form>(entry ? formFrom(entry) : emptyForm);
  const set = (patch: Partial<Form>) => setForm((f) => ({ ...f, ...patch }));

  const save = useMutation({
    mutationFn: () => {
      const input: KnowledgeEntryInput = {
        title: form.title.trim(),
        content: form.content,
        tags: parseTags(form.tags),
        enabled: form.enabled,
        source_url: form.sourceUrl.trim(),
      };
      return entry ? api.updateKnowledgeEntry(entry.id, input) : api.createKnowledgeEntry(input);
    },
    onSuccess: (saved) => {
      toast.success(t("Saved"));
      void onSaved(saved);
    },
    onError: (e) => toast.error(t("Save failed: {error}", { error: e.message })),
  });

  const remove = useMutation({
    mutationFn: () => api.deleteKnowledgeEntry(entry?.id ?? 0),
    onSuccess: () => {
      toast.success(t('Entry "{name}" deleted', { name: entry?.title ?? "" }));
      onDeleted();
    },
    onError: (e) => toast.error(t("Delete failed: {error}", { error: e.message })),
  });

  const title = form.title.trim();
  const contentLength = form.content.trim().length;
  const canSave =
    title.length > 0 &&
    title.length <= MAX_TITLE &&
    contentLength > 0 &&
    contentLength <= MAX_CONTENT &&
    validUrl(form.sourceUrl) &&
    !save.isPending &&
    !remove.isPending;

  return (
    <>
      <div className="grid flex-1 content-start gap-4 overflow-y-auto px-4 py-2">
        {entry?.author === "agent" && (
          <div className="bg-muted/50 text-muted-foreground flex flex-wrap items-center gap-1.5 rounded-md border px-3 py-2 text-xs">
            <BotIcon className="size-3.5" />
            <span>{t("Written by the AI. Review it and disable or delete it if it is wrong.")}</span>
            {entry.task_id ? (
              <Link
                className="text-primary underline-offset-2 hover:underline"
                href={`/function/tasks/detail?id=${entry.task_id}`}
              >
                {t("Task #{id}", { id: entry.task_id })}
              </Link>
            ) : null}
          </div>
        )}
        <div className="grid gap-1.5">
          <Label htmlFor="kb-title">{t("Title")}</Label>
          <Input
            id="kb-title"
            placeholder={t("e.g. Engagement rules for the staging environment")}
            value={form.title}
            maxLength={MAX_TITLE}
            onChange={(e) => set({ title: e.target.value })}
          />
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor="kb-tags">{t("Tags")}</Label>
          <Input
            id="kb-tags"
            placeholder={t("Comma-separated, e.g. rules, login, api")}
            value={form.tags}
            onChange={(e) => set({ tags: e.target.value })}
          />
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor="kb-source">{t("Source URL")}</Label>
          <Input
            id="kb-source"
            type="url"
            placeholder="https://medium.com/…"
            value={form.sourceUrl}
            aria-invalid={!validUrl(form.sourceUrl)}
            onChange={(e) => set({ sourceUrl: e.target.value })}
          />
        </div>
        <div className="grid gap-1.5">
          <div className="flex items-center justify-between">
            <Label htmlFor="kb-content">{t("Content")}</Label>
            <span className="text-muted-foreground text-xs tabular-nums">
              {contentLength} / {MAX_CONTENT}
            </span>
          </div>
          <Textarea
            id="kb-content"
            rows={18}
            className="font-mono text-xs"
            placeholder={t(
              "Write or paste what the AI should know: an article or write-up, methodology, target background, rules of engagement, known false positives…",
            )}
            value={form.content}
            onChange={(e) => set({ content: e.target.value })}
          />
        </div>
        <div className="flex items-center gap-3">
          <Switch id="kb-enabled" checked={form.enabled} onCheckedChange={(v) => set({ enabled: v })} />
          <Label htmlFor="kb-enabled">{t("Available to the AI")}</Label>
        </div>
      </div>
      <SheetFooter className="flex-row justify-between border-t">
        {entry ? (
          <AlertDialog>
            <AlertDialogTrigger asChild>
              <Button variant="outline" className="text-destructive" disabled={!canDelete || remove.isPending}>
                <Trash2Icon /> {t("Delete")}
              </Button>
            </AlertDialogTrigger>
            <AlertDialogContent>
              <AlertDialogHeader>
                <AlertDialogTitle>{t('Delete entry "{name}"?', { name: entry.title })}</AlertDialogTitle>
                <AlertDialogDescription>
                  {t("The AI will no longer see this entry. This action cannot be undone.")}
                </AlertDialogDescription>
              </AlertDialogHeader>
              <AlertDialogFooter>
                <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
                <AlertDialogAction onClick={() => remove.mutate()} disabled={!canDelete}>
                  {t("Delete")}
                </AlertDialogAction>
              </AlertDialogFooter>
            </AlertDialogContent>
          </AlertDialog>
        ) : (
          <span />
        )}
        <Button onClick={() => save.mutate()} disabled={!canSave}>
          <SaveIcon /> {t("Save")}
        </Button>
      </SheetFooter>
    </>
  );
}

export default function KnowledgeBasePage() {
  // editing: undefined = drawer closed, null = new entry, number = entry id.
  const [editing, setEditing] = React.useState<number | null | undefined>(undefined);
  const [filter, setFilter] = React.useState("");
  const [author, setAuthor] = React.useState<AuthorFilter>("all");

  const queryClient = useQueryClient();
  const entriesQuery = useQuery({ queryKey: queryKeys.knowledgeEntries(), queryFn: api.knowledgeEntries });
  const entries = entriesQuery.data ?? [];
  const entriesSeen = useReadState(queryKeys.knowledgeEntries(), { silent: true }).seen;
  const reload = React.useCallback(() => {
    void refreshQueries(queryClient, { queryKey: queryKeys.knowledgeEntries() });
  }, [queryClient]);

  const visible = entries.filter((e) => (author === "all" || e.author === author) && matches(e, filter));
  const agentCount = entries.filter((e) => e.author === "agent").length;
  const enabledCount = entries.filter((e) => e.enabled).length;
  const current = typeof editing === "number" ? (entries.find((e) => e.id === editing) ?? null) : null;
  const open = editing === null || current !== null;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">{t("Knowledge Base")}</h1>
          <p className="text-muted-foreground text-sm">
            {t(
              "Knowledge the planner, the workers and the chat agents use: articles, techniques, methodology, rules of engagement, known false positives. The agents read it with knowledge_base_search and record their own lessons with knowledge_base_write; entries written by the AI are marked and can be edited, disabled or deleted here.",
            )}
          </p>
        </div>
        <Button size="sm" onClick={() => setEditing(null)}>
          <PlusIcon /> {t("New entry")}
        </Button>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t("Entries")}</CardTitle>
          <CardDescription>
            {entriesQuery.data !== undefined &&
              t("{count} total, {enabled} available to the AI, {agent} written by the AI", {
                count: entries.length,
                enabled: enabledCount,
                agent: agentCount,
              })}
          </CardDescription>
        </CardHeader>
        <CardContent className="grid gap-3">
          {entriesQuery.isError && (
            <ReadErrorNotice error={entriesQuery.error} onRetry={() => void entriesQuery.refetch()} />
          )}
          {entries.length > 0 && (
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative w-full max-w-sm">
                <SearchIcon className="text-muted-foreground absolute top-1/2 left-2.5 size-4 -translate-y-1/2" />
                <Input
                  className="pl-8"
                  placeholder={t("Filter by title, tag or content")}
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                />
              </div>
              <ToggleGroup
                type="single"
                value={author}
                onValueChange={(value) => value && setAuthor(value as AuthorFilter)}
                variant="outline"
                size="sm"
                spacing={0}
              >
                <ToggleGroupItem value="all">{t("All")}</ToggleGroupItem>
                <ToggleGroupItem value="operator">{t("Operator")}</ToggleGroupItem>
                <ToggleGroupItem value="agent">{t("Written by the AI")}</ToggleGroupItem>
              </ToggleGroup>
            </div>
          )}
          {entriesQuery.data === undefined ? (
            !entriesQuery.isError && <p className="text-muted-foreground py-6 text-center text-sm">{t("Loading…")}</p>
          ) : entries.length === 0 ? (
            <div className="text-muted-foreground flex flex-col items-center gap-2 py-10 text-center text-sm">
              <BookOpen className="size-6" />
              <p>{t("No entries yet. Add the first note the AI should know about.")}</p>
            </div>
          ) : visible.length === 0 ? (
            <p className="text-muted-foreground py-6 text-center text-sm">{t("No entries match the filter.")}</p>
          ) : (
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {visible.map((e) => (
                <button
                  key={e.id}
                  type="button"
                  onClick={() => setEditing(e.id)}
                  className="hover:border-primary/50 flex flex-col gap-2 rounded-lg border p-4 text-left transition-colors"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <BookOpen className="text-muted-foreground size-4" />
                    <span className="text-sm font-medium">{e.title}</span>
                    {e.author === "agent" && (
                      <Badge variant="secondary" className="gap-1 px-1.5 py-0 text-[10px]">
                        <BotIcon className="size-3" />
                        {t("AI")}
                      </Badge>
                    )}
                    {!e.enabled && (
                      <Badge variant="outline" className="text-destructive px-1.5 py-0 text-[10px]">
                        {t("Disabled")}
                      </Badge>
                    )}
                  </div>
                  <p className="text-muted-foreground line-clamp-3 min-h-12 text-xs whitespace-pre-line">{e.content}</p>
                  <div className="text-muted-foreground flex flex-wrap items-center gap-1.5 text-[10px]">
                    {e.tags.map((tag) => (
                      <span key={tag} className="rounded border px-1.5 py-0.5">
                        {tag}
                      </span>
                    ))}
                    {e.source_url && <ExternalLinkIcon className="size-3" aria-label={t("Source URL")} />}
                    <span className="ml-auto">{formatShortDateTime(e.updated_at, { seconds: false, year: true })}</span>
                  </div>
                </button>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <Sheet open={open} onOpenChange={(o) => !o && setEditing(undefined)}>
        <SheetContent
          side="right"
          className="flex flex-col gap-0 p-0 data-[side=right]:w-full data-[side=right]:sm:max-w-2xl"
        >
          {open && (
            <>
              <SheetHeader className="px-4">
                <SheetTitle>{current ? current.title : t("New entry")}</SheetTitle>
                <SheetDescription>
                  {t("Knowledge for the AI. It never widens the scope or overrides approvals and constraints.")}
                </SheetDescription>
              </SheetHeader>
              <EntryEditor
                key={current?.id ?? "new"}
                entry={current}
                canDelete={entriesSeen}
                onSaved={async (saved) => {
                  // Write the saved entry first so the drawer stays open on a new entry
                  // while the list refetches.
                  await writeQueryData<KnowledgeEntry[]>(queryClient, queryKeys.knowledgeEntries(), (list = []) => [
                    saved,
                    ...list.filter((x) => x.id !== saved.id),
                  ]);
                  setEditing(saved.id);
                  reload();
                }}
                onDeleted={() => {
                  setEditing(undefined);
                  reload();
                }}
              />
            </>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
