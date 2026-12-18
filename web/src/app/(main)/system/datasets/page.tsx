"use client";

import * as React from "react";

import Link from "next/link";

import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  BotIcon,
  CheckIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  Database,
  DownloadIcon,
  PlusIcon,
  RefreshCwIcon,
  SaveIcon,
  SearchIcon,
  SquareIcon,
  Trash2Icon,
  UploadIcon,
  XIcon,
} from "lucide-react";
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
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import { refreshQueries } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import type { Dataset, DatasetCatalogItem, DatasetEntry, DatasetEntryStatus } from "@/lib/types";

const PAGE_SIZE = 25;
const ALL = "all";

function parseTags(raw: string): string[] {
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function kindLabel(kind: Dataset["kind"]): string {
  if (kind === "agent") return t("AI lessons");
  if (kind === "import") return t("Imported");
  return t("Manual");
}

function authorLabel(e: DatasetEntry): string {
  if (e.author === "agent") return t("AI");
  if (e.author === "operator") return t("Operator");
  return t("Imported");
}

function StatusBadge({ status }: { status: DatasetEntryStatus }) {
  if (status === "approved") return <Badge variant="secondary">{t("Approved")}</Badge>;
  if (status === "rejected")
    return (
      <Badge variant="outline" className="text-destructive">
        {t("Rejected")}
      </Badge>
    );
  return <Badge variant="outline">{t("Unverified")}</Badge>;
}

function ImportState({ ds }: { ds: Dataset }) {
  if (ds.import_status === "running")
    return (
      <span className="inline-flex items-center gap-1 text-primary text-xs">
        <RefreshCwIcon className="size-3 animate-spin" />
        {t("Importing… {count} rows", { count: ds.import_progress.toLocaleString() })}
      </span>
    );
  if (ds.import_status === "error")
    return (
      <span className="line-clamp-2 text-destructive text-xs" title={ds.import_error}>
        {t("Import failed: {error}", { error: ds.import_error })}
      </span>
    );
  if (ds.last_import_at)
    return (
      <span className="text-muted-foreground text-xs">
        {t("Imported {date}", { date: formatShortDateTime(ds.last_import_at, { seconds: false, year: true }) })}
      </span>
    );
  return null;
}

// DatasetRow is one installed dataset with its actions.
function DatasetRow({ ds, busy, onChanged }: { ds: Dataset; busy: boolean; onChanged: () => void }) {
  const fileRef = React.useRef<HTMLInputElement>(null);
  const [replace, setReplace] = React.useState(false);
  const onError = (e: Error) => toast.error(e.message);

  const toggle = useMutation({
    mutationFn: (enabled: boolean) => api.updateDataset(ds.id, { enabled }),
    onSuccess: onChanged,
    onError,
  });
  const upload = useMutation({
    mutationFn: (file: File) => api.uploadDataset(ds.id, file, replace),
    onSuccess: (r) => {
      toast.success(
        t("{inserted} rows imported, {duplicates} duplicates, {skipped} unusable", {
          inserted: r.inserted,
          duplicates: r.duplicates,
          skipped: r.skipped,
        }),
      );
      onChanged();
    },
    onError,
  });
  const reimport = useMutation({ mutationFn: () => api.reimportDataset(ds.id), onSuccess: onChanged, onError });
  const cancel = useMutation({ mutationFn: () => api.cancelDatasetImport(ds.id), onSuccess: onChanged, onError });
  const remove = useMutation({
    mutationFn: () => api.deleteDataset(ds.id),
    onSuccess: () => {
      toast.success(t('Dataset "{name}" deleted', { name: ds.name }));
      onChanged();
    },
    onError,
  });
  const running = ds.import_status === "running";
  const hasHF = typeof ds.spec?.hf_path === "string" && ds.spec.hf_path !== "";

  return (
    <TableRow>
      <TableCell className="max-w-sm">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="font-medium text-sm">{ds.name}</span>
          <Badge variant={ds.kind === "agent" ? "default" : "outline"} className="px-1.5 py-0 text-[10px]">
            {ds.kind === "agent" && <BotIcon className="size-3" />}
            {kindLabel(ds.kind)}
          </Badge>
          {ds.license && (
            <Badge variant="outline" className="px-1.5 py-0 text-[10px]">
              {ds.license}
            </Badge>
          )}
        </div>
        <div className="font-mono text-[10px] text-muted-foreground">{ds.slug}</div>
        {ds.description && <p className="line-clamp-2 text-muted-foreground text-xs">{ds.description}</p>}
        <ImportState ds={ds} />
      </TableCell>
      <TableCell className="whitespace-nowrap text-right text-xs tabular-nums">
        {ds.entry_count.toLocaleString()}
        {ds.unverified_count > 0 && (
          <div className="text-muted-foreground">{t("{count} unverified", { count: ds.unverified_count })}</div>
        )}
      </TableCell>
      <TableCell>
        <Switch
          checked={ds.enabled}
          disabled={toggle.isPending}
          aria-label={t("Available to the AI")}
          onCheckedChange={(v) => toggle.mutate(v)}
        />
      </TableCell>
      <TableCell>
        <div className="flex flex-wrap justify-end gap-1.5">
          {ds.kind !== "agent" && (
            <>
              <input
                ref={fileRef}
                type="file"
                accept=".jsonl,.json,.ndjson,application/json"
                className="hidden"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  e.target.value = "";
                  if (f) upload.mutate(f);
                }}
              />
              <div className="flex items-center gap-1">
                <Checkbox
                  id={`ds-replace-${ds.id}`}
                  checked={replace}
                  onCheckedChange={(v) => setReplace(v === true)}
                />
                <Label htmlFor={`ds-replace-${ds.id}`} className="text-[10px] text-muted-foreground">
                  {t("Replace")}
                </Label>
              </div>
              <Button
                size="sm"
                variant="outline"
                disabled={upload.isPending || running}
                onClick={() => fileRef.current?.click()}
              >
                <UploadIcon /> {upload.isPending ? t("Uploading…") : t("Upload JSONL")}
              </Button>
            </>
          )}
          {hasHF &&
            (running ? (
              <Button size="sm" variant="outline" disabled={cancel.isPending} onClick={() => cancel.mutate()}>
                <SquareIcon /> {t("Cancel")}
              </Button>
            ) : (
              <Button
                size="sm"
                variant="outline"
                disabled={busy || reimport.isPending}
                onClick={() => reimport.mutate()}
              >
                <RefreshCwIcon /> {t("Re-import")}
              </Button>
            ))}
          {ds.kind !== "agent" && (
            <AlertDialog>
              <AlertDialogTrigger asChild>
                <Button size="sm" variant="outline" className="text-destructive" disabled={running || remove.isPending}>
                  <Trash2Icon />
                </Button>
              </AlertDialogTrigger>
              <AlertDialogContent>
                <AlertDialogHeader>
                  <AlertDialogTitle>{t('Delete dataset "{name}"?', { name: ds.name })}</AlertDialogTitle>
                  <AlertDialogDescription>
                    {t("All {count} entries are deleted and the AI no longer sees them.", {
                      count: ds.entry_count.toLocaleString(),
                    })}
                  </AlertDialogDescription>
                </AlertDialogHeader>
                <AlertDialogFooter>
                  <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
                  <AlertDialogAction onClick={() => remove.mutate()}>{t("Delete")}</AlertDialogAction>
                </AlertDialogFooter>
              </AlertDialogContent>
            </AlertDialog>
          )}
        </div>
      </TableCell>
    </TableRow>
  );
}

function CatalogCard({
  item,
  busy,
  onImport,
}: {
  item: DatasetCatalogItem;
  busy: boolean;
  onImport: (id: string) => void;
}) {
  return (
    <div className="flex flex-col gap-2 rounded-lg border p-3">
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="font-medium text-sm">{item.name}</span>
        {item.recommended && <Badge className="px-1.5 py-0 text-[10px]">{t("Recommended")}</Badge>}
      </div>
      {item.description && <p className="line-clamp-3 text-muted-foreground text-xs">{item.description}</p>}
      <div className="flex flex-wrap gap-1.5 text-[10px] text-muted-foreground">
        <span className="rounded border px-1.5 py-0.5">{item.category}</span>
        <span className="rounded border px-1.5 py-0.5">{item.license}</span>
        <span className="rounded border px-1.5 py-0.5">{t("{rows} rows", { rows: item.rows })}</span>
        {item.max_rows ? (
          <span className="rounded border px-1.5 py-0.5">
            {t("limit {count}", { count: item.max_rows.toLocaleString() })}
          </span>
        ) : null}
      </div>
      <div className="mt-auto flex items-center justify-between gap-2">
        <a
          className="truncate text-[10px] text-primary underline-offset-2 hover:underline"
          href={`https://huggingface.co/datasets/${item.hf_path}`}
          target="_blank"
          rel="noreferrer"
        >
          {item.hf_path}
          {item.config ? ` · ${item.config}` : ""}
        </a>
        {item.installed ? (
          <Badge variant="secondary">{t("Installed")}</Badge>
        ) : (
          <Button size="sm" variant="outline" disabled={busy} onClick={() => onImport(item.id)}>
            <DownloadIcon /> {t("Import")}
          </Button>
        )}
      </div>
    </div>
  );
}

// NewDatasetDialog creates an empty manual dataset or imports a pasted
// AIRecon-compatible meta.json from HuggingFace.
function NewDatasetDialog({
  open,
  onOpenChange,
  onDone,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  onDone: () => void;
}) {
  const [mode, setMode] = React.useState<"manual" | "spec">("manual");
  const [name, setName] = React.useState("");
  const [category, setCategory] = React.useState("");
  const [description, setDescription] = React.useState("");
  const [spec, setSpec] = React.useState("");
  const create = useMutation({
    mutationFn: async () => {
      if (mode === "manual") {
        return api.createDataset({ name: name.trim(), category: category.trim(), description: description.trim() });
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(spec);
      } catch {
        throw new Error(t("The spec is not valid JSON"));
      }
      return api.importDatasetHF({ spec: parsed });
    },
    onSuccess: (ds) => {
      toast.success(t('Dataset "{name}" created', { name: ds.name }));
      setName("");
      setCategory("");
      setDescription("");
      setSpec("");
      onOpenChange(false);
      onDone();
    },
    onError: (e) => toast.error(e.message),
  });
  const canSave = mode === "manual" ? name.trim() !== "" : spec.trim() !== "";
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>{t("New dataset")}</DialogTitle>
          <DialogDescription>
            {t(
              "Create an empty dataset to fill with JSONL uploads or by hand, or import a HuggingFace dataset described by an AIRecon meta.json.",
            )}
          </DialogDescription>
        </DialogHeader>
        <Tabs value={mode} onValueChange={(v) => setMode(v as "manual" | "spec")}>
          <TabsList>
            <TabsTrigger value="manual">{t("Empty dataset")}</TabsTrigger>
            <TabsTrigger value="spec">{t("HuggingFace meta.json")}</TabsTrigger>
          </TabsList>
          <TabsContent value="manual" className="grid gap-3 pt-2">
            <div className="grid gap-1.5">
              <Label htmlFor="ds-name">{t("Name")}</Label>
              <Input id="ds-name" value={name} maxLength={200} onChange={(e) => setName(e.target.value)} />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="ds-category">{t("Category")}</Label>
              <Input
                id="ds-category"
                placeholder="web, api, recon"
                value={category}
                maxLength={40}
                onChange={(e) => setCategory(e.target.value)}
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="ds-desc">{t("Description")}</Label>
              <Textarea id="ds-desc" rows={3} value={description} onChange={(e) => setDescription(e.target.value)} />
            </div>
          </TabsContent>
          <TabsContent value="spec" className="grid gap-1.5 pt-2">
            <Label htmlFor="ds-spec">meta.json</Label>
            <Textarea
              id="ds-spec"
              rows={12}
              className="font-mono text-xs"
              placeholder={
                '{\n  "name": "My dataset",\n  "hf_path": "owner/name",\n  "split": "train",\n  "category": "web",\n  "license": "mit",\n  "fields": { "query": "instruction", "answer": "output" },\n  "max_rows": 20000\n}'
              }
              value={spec}
              onChange={(e) => setSpec(e.target.value)}
            />
          </TabsContent>
        </Tabs>
        <DialogFooter>
          <Button onClick={() => create.mutate()} disabled={!canSave || create.isPending}>
            <SaveIcon /> {mode === "manual" ? t("Create") : t("Import")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// EntryEditor edits one entry (or creates one in datasetId).
function EntryEditor({
  entry,
  datasetId,
  onSaved,
  onDeleted,
}: {
  entry: DatasetEntry | null;
  datasetId: number;
  onSaved: () => void;
  onDeleted: () => void;
}) {
  const [query, setQuery] = React.useState(entry?.query ?? "");
  const [answer, setAnswer] = React.useState(entry?.answer ?? "");
  const [context, setContext] = React.useState(entry?.context ?? "");
  const [tags, setTags] = React.useState(entry?.tags.join(", ") ?? "");
  const [status, setStatus] = React.useState<DatasetEntryStatus>(entry?.status ?? "approved");
  const save = useMutation({
    mutationFn: () => {
      const input = { query, answer, context, tags: parseTags(tags), status };
      return entry ? api.updateDatasetEntry(entry.id, input) : api.createDatasetEntry(datasetId, input);
    },
    onSuccess: () => {
      toast.success(t("Saved"));
      onSaved();
    },
    onError: (e) => toast.error(t("Save failed: {error}", { error: e.message })),
  });
  const remove = useMutation({
    mutationFn: () => api.deleteDatasetEntry(entry?.id ?? 0),
    onSuccess: onDeleted,
    onError: (e) => toast.error(t("Delete failed: {error}", { error: e.message })),
  });
  return (
    <>
      <div className="grid flex-1 content-start gap-4 overflow-y-auto px-4 py-2">
        {entry?.author === "agent" && (
          <div className="flex flex-wrap items-center gap-1.5 rounded-md border bg-muted/50 px-3 py-2 text-muted-foreground text-xs">
            <BotIcon className="size-3.5" />
            <span>
              {t("Recorded by the AI, confirmed {count} times. Approve it only if it is correct and reusable.", {
                count: entry.confirmations,
              })}
            </span>
            {entry.task_id ? (
              <Link
                className="text-primary underline-offset-2 hover:underline"
                href={`/function/tasks/detail?id=${entry.task_id}`}
              >
                {t("Task #{id}", { id: entry.task_id })}
              </Link>
            ) : null}
            {entry.finding_id ? (
              <Link
                className="text-primary underline-offset-2 hover:underline"
                href={`/function/findings/detail?id=${entry.finding_id}`}
              >
                {t("Finding #{id}", { id: entry.finding_id })}
              </Link>
            ) : null}
          </div>
        )}
        <div className="grid gap-1.5">
          <Label htmlFor="de-query">{t("Question or situation")}</Label>
          <Textarea id="de-query" rows={3} value={query} onChange={(e) => setQuery(e.target.value)} />
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor="de-answer">{t("Answer, technique or payload")}</Label>
          <Textarea
            id="de-answer"
            rows={14}
            className="font-mono text-xs"
            value={answer}
            onChange={(e) => setAnswer(e.target.value)}
          />
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor="de-context">{t("Context")}</Label>
          <Textarea id="de-context" rows={3} value={context} onChange={(e) => setContext(e.target.value)} />
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor="de-tags">{t("Tags")}</Label>
          <Input id="de-tags" value={tags} onChange={(e) => setTags(e.target.value)} />
        </div>
        <div className="grid gap-1.5">
          <Label>{t("Status")}</Label>
          <Select value={status} onValueChange={(v) => setStatus(v as DatasetEntryStatus)}>
            <SelectTrigger className="w-48">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="approved">{t("Approved")}</SelectItem>
              <SelectItem value="unverified">{t("Unverified")}</SelectItem>
              <SelectItem value="rejected">{t("Rejected")}</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </div>
      <SheetFooter className="flex-row justify-between border-t">
        {entry ? (
          <Button
            variant="outline"
            className="text-destructive"
            disabled={remove.isPending}
            onClick={() => remove.mutate()}
          >
            <Trash2Icon /> {t("Delete")}
          </Button>
        ) : (
          <span />
        )}
        <Button onClick={() => save.mutate()} disabled={!query.trim() || !answer.trim() || save.isPending}>
          <SaveIcon /> {t("Save")}
        </Button>
      </SheetFooter>
    </>
  );
}

// EntriesPanel lists entries with filters; review mode shows the AI lessons
// awaiting review with bulk approve / reject.
function EntriesPanel({ datasets, review }: { datasets: Dataset[]; review: boolean }) {
  const queryClient = useQueryClient();
  const [input, setInput] = React.useState("");
  const [search, setSearch] = React.useState("");
  const [datasetId, setDatasetId] = React.useState(0);
  const [status, setStatus] = React.useState<string>(review ? "unverified" : ALL);
  const [page, setPage] = React.useState(1);
  const [selected, setSelected] = React.useState<number[]>([]);
  const [editing, setEditing] = React.useState<DatasetEntry | null | undefined>(undefined);

  React.useEffect(() => {
    const h = setTimeout(() => {
      setSearch(input);
      setPage(1);
    }, 300);
    return () => clearTimeout(h);
  }, [input]);

  const author = review ? "agent" : "";
  const statusFilter = status === ALL ? "" : status;
  const entriesQuery = useQuery({
    queryKey: queryKeys.datasetEntries(search, datasetId, statusFilter, author, page),
    queryFn: () =>
      api.datasetEntries({
        q: search,
        datasetId,
        status: statusFilter as DatasetEntryStatus | "",
        author,
        page,
        pageSize: PAGE_SIZE,
      }),
    placeholderData: keepPreviousData,
  });
  const data = entriesQuery.data;
  const pages = Math.max(1, Math.ceil((data?.total ?? 0) / PAGE_SIZE));
  const reload = () => {
    setSelected([]);
    void refreshQueries(queryClient, { queryKey: ["datasetEntries"] });
    void refreshQueries(queryClient, { queryKey: queryKeys.datasets() });
  };
  const reviewMut = useMutation({
    mutationFn: (s: DatasetEntryStatus) => api.reviewDatasetEntries(selected, s),
    onSuccess: (r) => {
      toast.success(t("{count} entries updated", { count: r.updated }));
      reload();
    },
    onError: (e) => toast.error(e.message),
  });
  const items = data?.items ?? [];
  const allSelected = items.length > 0 && items.every((e) => selected.includes(e.id));
  const manualDataset = datasets.find((d) => d.id === datasetId && d.kind !== "agent");

  return (
    <div className="grid gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative w-full max-w-sm">
          <SearchIcon className="absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            className="pl-8"
            placeholder={t("Search, e.g. jwt kid injection")}
            value={input}
            onChange={(e) => setInput(e.target.value)}
          />
        </div>
        {!review && (
          <>
            <Select
              value={String(datasetId)}
              onValueChange={(v) => {
                setDatasetId(Number(v));
                setPage(1);
              }}
            >
              <SelectTrigger className="w-full sm:w-56">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="0">{t("All datasets")}</SelectItem>
                {datasets.map((d) => (
                  <SelectItem key={d.id} value={String(d.id)}>
                    {d.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select
              value={status}
              onValueChange={(v) => {
                setStatus(v);
                setPage(1);
              }}
            >
              <SelectTrigger className="w-full sm:w-40">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={ALL}>{t("All statuses")}</SelectItem>
                <SelectItem value="approved">{t("Approved")}</SelectItem>
                <SelectItem value="unverified">{t("Unverified")}</SelectItem>
                <SelectItem value="rejected">{t("Rejected")}</SelectItem>
              </SelectContent>
            </Select>
            {manualDataset && (
              <Button size="sm" variant="outline" onClick={() => setEditing(null)}>
                <PlusIcon /> {t("New entry")}
              </Button>
            )}
          </>
        )}
        {review && selected.length > 0 && (
          <div className="flex gap-2">
            <Button size="sm" disabled={reviewMut.isPending} onClick={() => reviewMut.mutate("approved")}>
              <CheckIcon /> {t("Approve {count}", { count: selected.length })}
            </Button>
            <Button
              size="sm"
              variant="outline"
              className="text-destructive"
              disabled={reviewMut.isPending}
              onClick={() => reviewMut.mutate("rejected")}
            >
              <XIcon /> {t("Reject {count}", { count: selected.length })}
            </Button>
          </div>
        )}
      </div>
      {entriesQuery.isError && (
        <ReadErrorNotice error={entriesQuery.error} onRetry={() => void entriesQuery.refetch()} />
      )}
      {data && items.length === 0 ? (
        <p className="py-8 text-center text-muted-foreground text-sm">
          {review ? t("No AI lessons are waiting for review.") : t("No entries match.")}
        </p>
      ) : (
        <div className="overflow-x-auto rounded-md border">
          <Table>
            <TableHeader>
              <TableRow>
                {review && (
                  <TableHead className="w-8">
                    <Checkbox
                      checked={allSelected}
                      aria-label={t("Select all")}
                      onCheckedChange={(v) => setSelected(v === true ? items.map((e) => e.id) : [])}
                    />
                  </TableHead>
                )}
                <TableHead>{t("Question or situation")}</TableHead>
                <TableHead>{t("Answer")}</TableHead>
                <TableHead>{t("Source")}</TableHead>
                <TableHead>{t("Status")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.map((e) => (
                <TableRow key={e.id} className="cursor-pointer" onClick={() => setEditing(e)}>
                  {review && (
                    <TableCell onClick={(ev) => ev.stopPropagation()}>
                      <Checkbox
                        checked={selected.includes(e.id)}
                        aria-label={t("Select")}
                        onCheckedChange={(v) =>
                          setSelected((s) => (v === true ? [...s, e.id] : s.filter((x) => x !== e.id)))
                        }
                      />
                    </TableCell>
                  )}
                  <TableCell className="max-w-xs align-top text-xs">
                    <p className="line-clamp-3 font-medium">{e.query}</p>
                    <div className="mt-1 flex flex-wrap gap-1">
                      {e.tags.slice(0, 5).map((tag) => (
                        <span key={tag} className="rounded border px-1 text-[10px] text-muted-foreground">
                          {tag}
                        </span>
                      ))}
                    </div>
                  </TableCell>
                  <TableCell className="max-w-md align-top">
                    <p className="line-clamp-4 whitespace-pre-line font-mono text-[11px] text-muted-foreground">
                      {e.answer}
                    </p>
                  </TableCell>
                  <TableCell className="whitespace-nowrap align-top text-xs">
                    <div>{e.dataset_name}</div>
                    <div className="text-muted-foreground">
                      {authorLabel(e)}
                      {e.confirmations > 1 ? ` · ×${e.confirmations}` : ""}
                    </div>
                  </TableCell>
                  <TableCell className="align-top">
                    <StatusBadge status={e.status} />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
      {data && data.total > PAGE_SIZE && (
        <div className="flex items-center justify-end gap-2 text-muted-foreground text-xs">
          <span className="mr-auto">{t("{count} entries", { count: data.total.toLocaleString() })}</span>
          <Button
            variant="outline"
            size="icon"
            aria-label={t("Previous page")}
            disabled={page <= 1}
            onClick={() => setPage((p) => p - 1)}
          >
            <ChevronLeftIcon />
          </Button>
          <span className="tabular-nums">{t("Page {page} of {pages}", { page, pages })}</span>
          <Button
            variant="outline"
            size="icon"
            aria-label={t("Next page")}
            disabled={page >= pages}
            onClick={() => setPage((p) => p + 1)}
          >
            <ChevronRightIcon />
          </Button>
        </div>
      )}
      <Sheet open={editing !== undefined} onOpenChange={(o) => !o && setEditing(undefined)}>
        <SheetContent
          side="right"
          className="flex flex-col gap-0 p-0 data-[side=right]:w-full data-[side=right]:sm:max-w-2xl"
        >
          {editing !== undefined && (
            <>
              <SheetHeader className="px-4">
                <SheetTitle>{editing ? editing.dataset_name : t("New entry")}</SheetTitle>
                <SheetDescription>
                  {t("Reference data for the AI. It never widens the scope or overrides approvals and constraints.")}
                </SheetDescription>
              </SheetHeader>
              <EntryEditor
                key={editing?.id ?? "new"}
                entry={editing}
                datasetId={datasetId}
                onSaved={() => {
                  setEditing(undefined);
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

export default function DatasetsPage() {
  const queryClient = useQueryClient();
  const [creating, setCreating] = React.useState(false);
  const overviewQuery = useQuery({
    queryKey: queryKeys.datasets(),
    queryFn: api.datasets,
    refetchInterval: (q) => (q.state.data?.running_import ? 3000 : false),
  });
  const overview = overviewQuery.data;
  const datasets = overview?.datasets ?? [];
  const reload = React.useCallback(() => {
    void refreshQueries(queryClient, { queryKey: queryKeys.datasets() });
    void refreshQueries(queryClient, { queryKey: ["datasetEntries"] });
  }, [queryClient]);
  const importCatalog = useMutation({
    mutationFn: (id: string) => api.importDatasetHF({ catalog_id: id }),
    onSuccess: (ds) => {
      toast.success(t('Importing "{name}" in the background', { name: ds.name }));
      reload();
    },
    onError: (e) => toast.error(e.message),
  });
  const busy = (overview?.running_import ?? 0) !== 0 || importCatalog.isPending;
  const unverified = datasets.reduce((n, d) => n + (d.kind === "agent" ? d.unverified_count : 0), 0);
  const total = datasets.reduce((n, d) => n + d.entry_count, 0);

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex items-start justify-between gap-3">
        <div>
          <h1 className="font-semibold text-xl tracking-tight">{t("Datasets")}</h1>
          <p className="text-muted-foreground text-sm">
            {t(
              "Security datasets the agents search with dataset_search: payloads, bypasses, detection patterns and methodology, imported from public datasets, written by you, or recorded by the AI with dataset_write after it proved a technique. AI lessons stay unverified until you approve them; the AI sees them labelled as unverified.",
            )}
          </p>
        </div>
        <Button size="sm" onClick={() => setCreating(true)}>
          <PlusIcon /> {t("New dataset")}
        </Button>
      </div>
      {overviewQuery.isError && (
        <ReadErrorNotice error={overviewQuery.error} onRetry={() => void overviewQuery.refetch()} />
      )}

      <Tabs defaultValue="datasets">
        <TabsList>
          <TabsTrigger value="datasets">{t("Datasets")}</TabsTrigger>
          <TabsTrigger value="review">
            {t("Review AI lessons")}
            {unverified > 0 && (
              <Badge variant="secondary" className="ml-1.5 px-1.5 py-0 text-[10px]">
                {unverified}
              </Badge>
            )}
          </TabsTrigger>
          <TabsTrigger value="entries">{t("Browse entries")}</TabsTrigger>
        </TabsList>

        <TabsContent value="datasets" className="grid gap-4 md:gap-6">
          <Card>
            <CardHeader>
              <CardTitle>{t("Installed")}</CardTitle>
              <CardDescription>
                {overview &&
                  t("{datasets} datasets, {entries} entries", {
                    datasets: datasets.length,
                    entries: total.toLocaleString(),
                  })}
              </CardDescription>
            </CardHeader>
            <CardContent>
              {overview === undefined ? (
                !overviewQuery.isError && (
                  <p className="py-6 text-center text-muted-foreground text-sm">{t("Loading…")}</p>
                )
              ) : (
                <div className="overflow-x-auto rounded-md border">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t("Dataset")}</TableHead>
                        <TableHead className="text-right">{t("Entries")}</TableHead>
                        <TableHead>{t("AI")}</TableHead>
                        <TableHead className="text-right">{t("Actions")}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {datasets.map((d) => (
                        <DatasetRow key={d.id} ds={d} busy={busy} onChanged={reload} />
                      ))}
                    </TableBody>
                  </Table>
                </div>
              )}
              <p className="mt-3 text-muted-foreground text-xs">
                {t(
                  "JSONL upload: one JSON object per line with query and answer (or question/instruction/prompt and response/output/completion, or a messages list); optional context and tags.",
                )}
              </p>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Database className="size-4" /> {t("HuggingFace catalog")}
              </CardTitle>
              <CardDescription>
                {t(
                  "Public security datasets (the same recipes as the AIRecon dataset installer). Imports run in the background through {endpoint}, one at a time. Licenses are as declared by each publisher; much of this data is machine-generated, so the AI treats it as hints to verify.",
                  { endpoint: overview?.hf_endpoint ?? "datasets-server.huggingface.co" },
                )}
              </CardDescription>
            </CardHeader>
            <CardContent className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {(overview?.catalog ?? []).map((item) => (
                <CatalogCard key={item.id} item={item} busy={busy} onImport={(id) => importCatalog.mutate(id)} />
              ))}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="review">
          <Card>
            <CardHeader>
              <CardTitle>{t("Review AI lessons")}</CardTitle>
              <CardDescription>
                {t(
                  "Lessons the agents recorded after proving a technique in a task. Approve the correct, reusable ones so they rank higher; reject wrong ones so the AI never sees them again.",
                )}
              </CardDescription>
            </CardHeader>
            <CardContent>
              <EntriesPanel datasets={datasets} review />
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="entries">
          <Card>
            <CardContent className="pt-6">
              <EntriesPanel datasets={datasets} review={false} />
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      <NewDatasetDialog open={creating} onOpenChange={setCreating} onDone={reload} />
    </div>
  );
}
