import AdminShell from "../AdminShell";
import SupplierImportClient from "./SupplierImportClient";

export default function SuppliersPage() {
  return (
    <AdminShell
      title="Supplier Orders"
      subtitle="Import supplier order confirmations via XML"
      loadingText="Loading..."
      maxWidth="max-w-4xl"
    >
      <SupplierImportClient />
    </AdminShell>
  );
}
