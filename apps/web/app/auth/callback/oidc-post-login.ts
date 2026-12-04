import type { QueryClient } from "@tanstack/react-query";
import { api } from "@multica/core/api";
import { workspaceKeys } from "@multica/core/workspace/queries";
import { paths, resolvePostAuthDestination } from "@multica/core/paths";
import type { User } from "@multica/core/types";

/**
 * Post-login destination for the OIDC callback; the same rules as the Google
 * web flow in page.tsx: `next` wins, then pending invitations for new users,
 * then the standard resolver.
 */
export async function resolveOidcPostLoginDestination(
  qc: QueryClient,
  user: User,
  nextUrl: string | null,
): Promise<string> {
  const wsList = await api.listWorkspaces();
  qc.setQueryData(workspaceKeys.list(), wsList);
  if (nextUrl) return nextUrl;
  const onboarded = user.onboarded_at != null;
  if (!onboarded) {
    try {
      const invites = await api.listMyInvitations();
      if (invites.length > 0) {
        qc.setQueryData(workspaceKeys.myInvitations(), invites);
        return paths.invitations();
      }
    } catch {
      // Non-fatal: fall through to the normal destination.
    }
  }
  return resolvePostAuthDestination(wsList, onboarded);
}
