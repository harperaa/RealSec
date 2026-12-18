import AdminShell from "../AdminShell";
import AnalyticsClient from "./AnalyticsClient";

export default function AnalyticsPage() {
  return (
    <AdminShell
      title="Visitor Analytics"
      subtitle="Monitor visitor traffic and IP addresses"
      loadingText="Loading..."
      maxWidth="max-w-6xl"
    >
      <AnalyticsClient />
    </AdminShell>
  );
}
