import AdminShell from "../AdminShell";
import ProductsManagementClient from "./ProductsManagementClient";

export default function AdminProductsPage() {
  return (
    <AdminShell
      title="Product Management"
      subtitle="Manage product images and details"
      loadingText="Loading products..."
      maxWidth="max-w-6xl"
    >
      <ProductsManagementClient />
    </AdminShell>
  );
}
