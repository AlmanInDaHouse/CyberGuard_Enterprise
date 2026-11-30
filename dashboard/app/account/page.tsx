import { AppShell, PageHeader } from "@/components/app-nav";
import { PasswordChangeForm } from "@/components/password-change-form";
import { signedIn } from "@/lib/signed-in";

export const dynamic = "force-dynamic";

/** `/account` (SPEC-026 §Operational §9, phase 1): the password change, for every role. */
export default async function AccountPage() {
  const { user } = await signedIn();
  return (
    <AppShell user={user} section="/account">
      <PageHeader kicker="Your account" title="Account">
        Role: {user.role}
      </PageHeader>
      <PasswordChangeForm />
    </AppShell>
  );
}
