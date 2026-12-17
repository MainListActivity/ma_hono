import { lazy, StrictMode, Suspense, useSyncExternalStore } from "react";
import { createRoot } from "react-dom/client";
import "./index.css";
import TenantLoginPage from "./pages/TenantLoginPage";
import { publicTenantLogin } from "./public-tenant-login";
import { isEmbedded } from "./embed";

if (isEmbedded) {
  document.documentElement.dataset.embedded = "true";
}

// 租户登录无需管理 Router/guard。未匹配路径交回原应用，而不是自行解释管理路由。
const AdminApp = lazy(() => import("./App"));
const currentLocation = () => window.location.pathname + window.location.search;
function onLocationChange(listener: () => void) {
  window.addEventListener("popstate", listener);
  return () => window.removeEventListener("popstate", listener);
}
function Entry() {
  const location = useSyncExternalStore(onLocationChange, currentLocation);
  const target = publicTenantLogin(location);
  if (target) return <TenantLoginPage key={location} {...target} />;
  return <Suspense fallback={null}><AdminApp /></Suspense>;
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Entry />
  </StrictMode>
);
