/** Store types shared by the RealSec UI (shapes mirror the OopsSec Store API). */
export interface Product {
  id: string;
  name: string;
  price: number;
  description: string | null;
  imageUrl: string;
}

export interface Review {
  id: string;
  content: string;
  author: string;
  createdAt: string;
}

export interface DeliveryAddress {
  street: string;
  city: string;
  state: string;
  zipCode: string;
  country: string;
}

export interface ProductCardProps {
  id: string;
  name: string;
  price: number;
  imageUrl: string;
}

export interface ProductGridProps {
  products: Product[];
  title?: string;
  subtitle?: string;
}

export interface ProductDetailClientProps {
  product: Product;
}
