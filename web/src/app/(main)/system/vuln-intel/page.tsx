"use client";

import * as React from "react";

import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronLeftIcon, ChevronRightIcon, Flame, RefreshCwIcon, SearchIcon, UploadIcon } from "lucide-react";
import { toast } from "sonner";

import { ReadErrorNotice } from "@/components/read-error-notice";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import { refreshQueries, writeQueryData } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import type { VulnIntelSource, VulnIntelSourceKey, VulnIntelStatus } from "@/lib/types";

const PAGE_SIZE = 50;

function percent(v: number): string {
  return `${(v * 100).toFixed(v >= 0.1 ? 0 : 1)}%`;
}

function sourceLabel(source: VulnIntelSourceKey): string {
  return source === "kev" ? t("CISA Known Exploited Vulnerabilities") : t("FIRST EPSS scores");
}

// SourceTile shows what one source has loaded and lets the operator import a
// file for it (air-gapped installs, or when the feed is blocked).
function SourceTile({
  src,
  busy,
  onImport,
}: {
  src: VulnIntelSource;
  busy: boolean;
  onImport: (source: VulnIntelSourceKey, file: File) => void;
}) {
  const fileRef = React.useRef<HTMLInputElement>(null);
  const loaded = src.item_count > 0;
  return (
    <div className="flex flex-col gap-2 rounded-lg border p-4">
      <div className="flex items-center justify-between gap-2">
        <span className="font-medium text-sm">{sourceLabel(src.source)}</span>
        {loaded ? (
          <Badge variant="secondary">{t("{count} entries", { count: src.item_count.toLocaleString() })}</Badge>
        ) : (
          <Badge variant="outline">{t("Not loaded")}</Badge>
        )}
      </div>
      <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-muted-foreground text-xs">
        {src.version && (
          <>
            <dt>{t("Version")}</dt>
            <dd className="break-all">{src.version}</dd>
          </>
        )}
        <dt>{t("Last sync")}</dt>
        <dd>{src.last_success_at ? formatShortDateTime(src.last_success_at, { seconds: false, year: true }) : "—"}</dd>
        {src.origin && (
          <>
            <dt>{t("Source")}</dt>
            <dd className="break-all">{src.origin}</dd>
          </>
        )}
      </dl>
      {src.last_error && (
        <Alert variant="destructive" className="py-2">
          <AlertDescription className="break-all text-xs">
            {t("Last attempt failed: {error}", { error: src.last_error })}
          </AlertDescription>
        </Alert>
      )}
      <input
        ref={fileRef}
        type="file"
        className="hidden"
        accept={src.source === "kev" ? ".json,application/json" : ".csv,.gz,text/csv,application/gzip"}
        onChange={(e) => {
          const file = e.target.files?.[0];
          e.target.value = "";
          if (file) onImport(src.source, file);
        }}
      />
      <Button
        variant="outline"
        size="sm"
        className="self-start"
        disabled={busy}
        onClick={() => fileRef.current?.click()}
      >
        <UploadIcon /> {src.source === "kev" ? t("Import KEV JSON") : t("Import EPSS CSV")}
      </Button>
    </div>
  );
}

export default function VulnIntelPage() {
  const queryClient = useQueryClient();
  const [query, setQuery] = React.useState("");
  const [search, setSearch] = React.useState("");
  const [ransomware, setRansomware] = React.useState(false);
  const [sort, setSort] = React.useState<"date_added" | "epss">("date_added");
  const [page, setPage] = React.useState(1);

  React.useEffect(() => {
    const id = window.setTimeout(() => {
      setSearch(query.trim());
      setPage(1);
    }, 300);
    return () => window.clearTimeout(id);
  }, [query]);

  const statusQuery = useQuery({ queryKey: queryKeys.vulnIntelStatus(), queryFn: api.vulnIntelStatus });
  const status = statusQuery.data;
  const kevLoaded = (status?.sources.find((s) => s.source === "kev")?.item_count ?? 0) > 0;

  const kevQuery = useQuery({
    queryKey: queryKeys.kevSearch(search, ransomware, sort, page),
    queryFn: () => api.searchKEV({ q: search, ransomware, sort, page, pageSize: PAGE_SIZE }),
    enabled: kevLoaded,
    placeholderData: keepPreviousData,
  });

  const applyStatus = async (next: VulnIntelStatus) => {
    await writeQueryData<VulnIntelStatus>(queryClient, queryKeys.vulnIntelStatus(), () => next);
    void refreshQueries(queryClient, { queryKey: ["kevSearch"] });
  };

  const reportResults = (next: VulnIntelStatus) => {
    for (const r of next.results ?? []) {
      if (r.error) {
        toast.error(t("{source}: {error}", { source: sourceLabel(r.source), error: r.error }));
      } else {
        toast.success(
          t("{source}: {count} entries loaded", {
            source: sourceLabel(r.source),
            count: (r.count ?? 0).toLocaleString(),
          }),
        );
      }
    }
  };

  const sync = useMutation({
    mutationFn: () => api.syncVulnIntel(),
    onSuccess: async (next) => {
      reportResults(next);
      await applyStatus(next);
    },
    onError: (e) => toast.error(t("Sync failed: {error}", { error: e.message })),
  });

  const importFile = useMutation({
    mutationFn: ({ source, file }: { source: VulnIntelSourceKey; file: File }) => api.importVulnIntel(source, file),
    onSuccess: async (next) => {
      reportResults(next);
      await applyStatus(next);
    },
    onError: (e) => toast.error(t("Import failed: {error}", { error: e.message })),
  });

  const autoSync = useMutation({
    mutationFn: (on: boolean) => api.setVulnIntelAutoSync(on),
    onSuccess: applyStatus,
    onError: (e) => toast.error(t("Save failed: {error}", { error: e.message })),
  });

  const busy = sync.isPending || importFile.isPending;
  const kev = kevQuery.data;
  const pages = kev ? Math.max(1, Math.ceil(kev.total / PAGE_SIZE)) : 1;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex items-start justify-between gap-3">
        <div>
          <h1 className="font-semibold text-xl tracking-tight">{t("Vulnerability Intel")}</h1>
          <p className="text-muted-foreground text-sm">
            {t(
              "The CISA Known Exploited Vulnerabilities catalog and FIRST EPSS exploitation scores, kept locally. The agents check CVEs and identified products with the vuln_intel_lookup tool and test known-exploited CVEs first; findings and reports mark CVEs that are in KEV.",
            )}
          </p>
        </div>
        <Button size="sm" onClick={() => sync.mutate()} disabled={busy || !status}>
          <RefreshCwIcon className={sync.isPending ? "animate-spin" : undefined} />{" "}
          {sync.isPending ? t("Syncing…") : t("Sync now")}
        </Button>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t("Sources")}</CardTitle>
          <CardDescription>
            {t(
              "Nothing is downloaded until you sync or turn on the daily sync. Offline installs can import the files instead: the KEV JSON from cisa.gov and the EPSS CSV (.csv or .csv.gz) from FIRST.",
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className="grid gap-4">
          {statusQuery.isError && (
            <ReadErrorNotice error={statusQuery.error} onRetry={() => void statusQuery.refetch()} />
          )}
          {status && (
            <>
              <div className="grid gap-3 md:grid-cols-2">
                {status.sources.map((src) => (
                  <SourceTile
                    key={src.source}
                    src={src}
                    busy={busy}
                    onImport={(source, file) => importFile.mutate({ source, file })}
                  />
                ))}
              </div>
              <div className="flex items-center gap-3">
                <Switch
                  id="vi-auto"
                  checked={status.auto_sync}
                  disabled={autoSync.isPending}
                  onCheckedChange={(v) => autoSync.mutate(v)}
                />
                <Label htmlFor="vi-auto">{t("Sync automatically once a day")}</Label>
              </div>
            </>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("Known Exploited Vulnerabilities")}</CardTitle>
          <CardDescription>
            {kev
              ? t("{count} matching entries", { count: kev.total.toLocaleString() })
              : t("Sync or import the KEV catalog to browse it.")}
          </CardDescription>
        </CardHeader>
        <CardContent className="grid gap-3">
          {kevLoaded && (
            <div className="flex flex-wrap items-center gap-3">
              <div className="relative w-full max-w-sm">
                <SearchIcon className="absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
                <Input
                  className="pl-8"
                  placeholder={t("Search CVE, vendor, product or name")}
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                />
              </div>
              <div className="flex items-center gap-2">
                <Switch
                  id="vi-ransomware"
                  checked={ransomware}
                  onCheckedChange={(v) => {
                    setRansomware(v);
                    setPage(1);
                  }}
                />
                <Label htmlFor="vi-ransomware">{t("Used in ransomware only")}</Label>
              </div>
              <Select
                value={sort}
                onValueChange={(v) => {
                  setSort(v as "date_added" | "epss");
                  setPage(1);
                }}
              >
                <SelectTrigger className="w-full sm:w-48">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="date_added">{t("Newest first")}</SelectItem>
                  <SelectItem value="epss">{t("Highest EPSS first")}</SelectItem>
                </SelectContent>
              </Select>
            </div>
          )}
          {kevQuery.isError && <ReadErrorNotice error={kevQuery.error} onRetry={() => void kevQuery.refetch()} />}
          {!kevLoaded && status && (
            <div className="flex flex-col items-center gap-2 py-10 text-center text-muted-foreground text-sm">
              <Flame className="size-6" />
              <p>{t("No KEV data yet. Use Sync now or import the catalog file.")}</p>
            </div>
          )}
          {kev && kev.items.length === 0 && (
            <p className="py-6 text-center text-muted-foreground text-sm">{t("No entries match the filter.")}</p>
          )}
          {kev && kev.items.length > 0 && (
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("CVE")}</TableHead>
                    <TableHead>{t("Vendor / product")}</TableHead>
                    <TableHead>{t("Vulnerability")}</TableHead>
                    <TableHead>{t("Added")}</TableHead>
                    <TableHead className="text-right">{t("EPSS")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {kev.items.map((e) => (
                    <TableRow key={e.cve_id}>
                      <TableCell className="whitespace-nowrap font-mono text-xs">
                        <a
                          className="text-primary underline-offset-2 hover:underline"
                          href={`https://nvd.nist.gov/vuln/detail/${e.cve_id}`}
                          target="_blank"
                          rel="noreferrer noopener"
                        >
                          {e.cve_id}
                        </a>
                      </TableCell>
                      <TableCell className="text-xs">
                        <div className="font-medium">{e.vendor_project}</div>
                        <div className="text-muted-foreground">{e.product}</div>
                      </TableCell>
                      <TableCell className="max-w-md text-xs">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span>{e.vulnerability_name}</span>
                          {e.known_ransomware && (
                            <Badge variant="destructive" className="px-1.5 py-0 text-[10px]">
                              {t("Ransomware")}
                            </Badge>
                          )}
                        </div>
                        <p className="line-clamp-2 text-muted-foreground" title={e.short_description}>
                          {e.short_description}
                        </p>
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-xs">{e.date_added ?? "—"}</TableCell>
                      <TableCell className="whitespace-nowrap text-right text-xs tabular-nums">
                        {e.epss ? percent(e.epss.epss) : "—"}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
          {kev && kev.total > PAGE_SIZE && (
            <div className="flex items-center justify-end gap-2 text-muted-foreground text-xs">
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
        </CardContent>
      </Card>
    </div>
  );
}
