import AdminShell from "../AdminShell";
import LiveManagementClient from "./LiveManagementClient";

export default function AdminLivePage() {
  return (
    <AdminShell
      title="Stream Management"
      subtitle="Control the OopsSec Live broadcast"
      loadingText="Loading stream..."
      maxWidth="max-w-3xl"
    >
      <LiveManagementClient />
    </AdminShell>
  );
}
