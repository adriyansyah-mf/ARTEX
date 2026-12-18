"use client";

import * as React from "react";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRoundIcon, PlusIcon, ShieldIcon, UserRound } from "lucide-react";
import { toast } from "sonner";

import { ReadErrorNotice } from "@/components/read-error-notice";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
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
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import { refreshQueries } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import type { AppUser } from "@/lib/types";

// Mirrors validatePassword on the server (at least 12 characters).
const MIN_PASSWORD = 12;

function when(v?: string): string {
  return v ? formatShortDateTime(v, { seconds: false, year: true }) : "—";
}

// UserDialog adds a user (user = null) or sets an existing user's password.
// Both need the caller's own current password.
function UserDialog({
  user,
  open,
  onOpenChange,
  onDone,
}: {
  user: AppUser | null;
  open: boolean;
  onOpenChange: (o: boolean) => void;
  onDone: () => void;
}) {
  const [username, setUsername] = React.useState("");
  const [displayName, setDisplayName] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [confirm, setConfirm] = React.useState("");
  const [current, setCurrent] = React.useState("");

  React.useEffect(() => {
    if (!open) {
      setUsername("");
      setDisplayName("");
      setPassword("");
      setConfirm("");
      setCurrent("");
    }
  }, [open]);

  const save = useMutation({
    mutationFn: () =>
      user
        ? api.updateUser(user.id, { password, current_password: current })
        : api.createUser({
            username: username.trim(),
            display_name: displayName.trim(),
            password,
            current_password: current,
          }),
    onSuccess: (u) => {
      toast.success(
        user ? t("Password of {name} changed", { name: u.username }) : t("User {name} added", { name: u.username }),
      );
      onOpenChange(false);
      onDone();
    },
    onError: (e) => toast.error(e.message),
  });

  const mismatch = confirm !== "" && confirm !== password;
  const canSave =
    (user !== null || (username.trim() !== "" && !/\s/.test(username.trim()))) &&
    password.length >= MIN_PASSWORD &&
    password === confirm &&
    current !== "" &&
    !save.isPending;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (canSave) save.mutate();
          }}
        >
          <DialogHeader>
            <DialogTitle>{user ? t("Set password of {name}", { name: user.username }) : t("Add user")}</DialogTitle>
            <DialogDescription>
              {user
                ? t("The user is signed out of every session and signs in again with the new password.")
                : t("Every user sees the same tasks, assets and findings and has the same rights.")}
            </DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-3 py-4">
            {!user && (
              <>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="u-name">{t("Username")}</Label>
                  <Input
                    id="u-name"
                    autoComplete="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    maxLength={128}
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                  />
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="u-display">{t("Display name")}</Label>
                  <Input
                    id="u-display"
                    maxLength={128}
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                  />
                </div>
              </>
            )}
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="u-pass">{t("New password")}</Label>
              <Input
                id="u-pass"
                type="password"
                autoComplete="new-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
              <p className="text-muted-foreground text-xs">{t("At least 12 characters.")}</p>
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="u-confirm">{t("Confirm new password")}</Label>
              <Input
                id="u-confirm"
                type="password"
                autoComplete="new-password"
                aria-invalid={mismatch}
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5 border-t pt-3">
              <Label htmlFor="u-current">{t("Your current password")}</Label>
              <Input
                id="u-current"
                type="password"
                autoComplete="current-password"
                value={current}
                onChange={(e) => setCurrent(e.target.value)}
              />
            </div>
          </div>
          <DialogFooter>
            <Button type="submit" disabled={!canSave}>
              {user ? <KeyRoundIcon /> : <PlusIcon />} {user ? t("Set password") : t("Add user")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function UserRow({
  user,
  onChanged,
  onSetPassword,
}: {
  user: AppUser;
  onChanged: () => void;
  onSetPassword: () => void;
}) {
  const toggle = useMutation({
    mutationFn: (enabled: boolean) => api.updateUser(user.id, { disabled: !enabled }),
    onSuccess: (u) => {
      toast.success(
        u.disabled_at
          ? t("User {name} disabled", { name: u.username })
          : t("User {name} enabled", { name: u.username }),
      );
      onChanged();
    },
    onError: (e) => toast.error(e.message),
  });
  const enabled = !user.disabled_at;
  return (
    <TableRow>
      <TableCell>
        <div className="flex flex-wrap items-center gap-1.5">
          <UserRound className="size-4 text-muted-foreground" />
          <span className="font-medium">{user.username}</span>
          {user.self && (
            <Badge variant="secondary" className="px-1.5 py-0 text-[10px]">
              {t("You")}
            </Badge>
          )}
          {user.is_break_glass && (
            <Badge variant="outline" className="gap-1 px-1.5 py-0 text-[10px]">
              <ShieldIcon className="size-3" />
              {t("Break-glass")}
            </Badge>
          )}
        </div>
        {user.display_name && <div className="text-muted-foreground text-xs">{user.display_name}</div>}
      </TableCell>
      <TableCell className="whitespace-nowrap text-xs">{when(user.last_login_at)}</TableCell>
      <TableCell className="whitespace-nowrap text-xs">{when(user.created_at)}</TableCell>
      <TableCell>
        <Switch
          checked={enabled}
          disabled={user.self || toggle.isPending}
          aria-label={t("Enabled")}
          onCheckedChange={(v) => toggle.mutate(v)}
        />
      </TableCell>
      <TableCell className="text-right">
        {user.source === "local" && (
          <Button size="sm" variant="outline" onClick={onSetPassword}>
            <KeyRoundIcon /> {t("Set password")}
          </Button>
        )}
      </TableCell>
    </TableRow>
  );
}

export default function UsersPage() {
  const queryClient = useQueryClient();
  const usersQuery = useQuery({ queryKey: queryKeys.users(), queryFn: api.users });
  const users = usersQuery.data ?? [];
  // dialog: undefined = closed, null = add user, AppUser = set that user's password.
  const [dialog, setDialog] = React.useState<AppUser | null | undefined>(undefined);
  const reload = React.useCallback(() => {
    void refreshQueries(queryClient, { queryKey: queryKeys.users() });
  }, [queryClient]);
  const enabledCount = users.filter((u) => !u.disabled_at).length;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex items-start justify-between gap-3">
        <div>
          <h1 className="font-semibold text-xl tracking-tight">{t("Users")}</h1>
          <p className="text-muted-foreground text-sm">
            {t(
              "Accounts that can sign in. Everyone works in the same team: the same tasks, assets and findings, and the same rights. Approval decisions are recorded under the user who made them. Adding a user or setting a password asks for your own password.",
            )}
          </p>
        </div>
        <Button size="sm" onClick={() => setDialog(null)}>
          <PlusIcon /> {t("Add user")}
        </Button>
      </div>
      <Card>
        <CardHeader>
          <CardTitle>{t("Accounts")}</CardTitle>
          <CardDescription>
            {usersQuery.data !== undefined &&
              t("{count} users, {enabled} enabled", { count: users.length, enabled: enabledCount })}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {usersQuery.isError && <ReadErrorNotice error={usersQuery.error} onRetry={() => void usersQuery.refetch()} />}
          {usersQuery.data === undefined ? (
            !usersQuery.isError && <p className="py-6 text-center text-muted-foreground text-sm">{t("Loading…")}</p>
          ) : (
            <div className="overflow-x-auto rounded-md border">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("User")}</TableHead>
                    <TableHead>{t("Last sign-in")}</TableHead>
                    <TableHead>{t("Created")}</TableHead>
                    <TableHead>{t("Enabled")}</TableHead>
                    <TableHead />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {users.map((u) => (
                    <UserRow key={u.id} user={u} onChanged={reload} onSetPassword={() => setDialog(u)} />
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>
      <UserDialog
        user={dialog ?? null}
        open={dialog !== undefined}
        onOpenChange={(o) => !o && setDialog(undefined)}
        onDone={reload}
      />
    </div>
  );
}
