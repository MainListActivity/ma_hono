import { createContext, lazy, Suspense, useContext, useState } from "react";
import {
  BrowserRouter,
  Navigate,
  Route,
  Routes,
  useParams,
  useSearchParams
} from "react-router";
import TenantLoginPage from "./pages/TenantLoginPage";
import AuthGuard from "./components/AuthGuard";

// 管理后台页面按路由懒加载：租户登录首屏不需要为这些大页面付解析/编译成本
const LoginPage = lazy(() => import("./pages/LoginPage"));
const VerificationResendPage = lazy(() => import("./pages/VerificationResendPage"));
const TenantsPage = lazy(() => import("./pages/TenantsPage"));
const TenantUsersPage = lazy(() => import("./pages/TenantUsersPage"));
const TenantClientsPage = lazy(() => import("./pages/TenantClientsPage"));

interface AuthContextValue {
  token: string | null;
  setToken: (token: string | null) => void;
}

export const AuthContext = createContext<AuthContextValue>({
  token: null,
  setToken: () => {}
});

export const useAuth = () => useContext(AuthContext);

// 管理 SPA 内的普通路由仍使用原 Router（含全部旧 URL 兼容逻辑）。
function RoutedTenantLogin() {
  const { tenant } = useParams<{ tenant: string }>();
  const [searchParams] = useSearchParams();
  return <TenantLoginPage tenantSlug={tenant} searchParams={searchParams} />;
}

export default function App() {
  const [token, setTokenState] = useState<string | null>(
    () => sessionStorage.getItem("admin_session_token")
  );

  const setToken = (t: string | null) => {
    if (t === null) {
      sessionStorage.removeItem("admin_session_token");
    } else {
      sessionStorage.setItem("admin_session_token", t);
    }
    setTokenState(t);
  };

  return (
    <AuthContext.Provider value={{ token, setToken }}>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<Suspense fallback={null}><LoginPage /></Suspense>} />
          <Route path="/login/:tenant" element={<RoutedTenantLogin />} />
          <Route path="/email/verification/resend/:tenant" element={<Suspense fallback={null}><VerificationResendPage /></Suspense>} />
          <Route element={<AuthGuard />}>
            <Route path="/tenants" element={<Suspense fallback={null}><TenantsPage /></Suspense>} />
            <Route path="/tenants/:tenantId/users" element={<Suspense fallback={null}><TenantUsersPage /></Suspense>} />
            <Route path="/tenants/:tenantId/clients" element={<Suspense fallback={null}><TenantClientsPage /></Suspense>} />
          </Route>
          <Route path="*" element={<Navigate to="/tenants" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthContext.Provider>
  );
}
