"use client";

import React, { createContext, useContext, useState, useEffect, useCallback, useRef } from "react";
import { useRouter } from "next/navigation";
import { fetchApi } from "./api";

export interface OrgInfo {
  id: string;
  name: string;
  slug: string;
  role: string;
  account_type?: string;
  demo_mode_enabled?: boolean;
}

export interface UserInfo {
  id: string;
  email: string;
  full_name: string;
  account_type?: string;
  is_platform_admin?: boolean;
  must_change_password?: boolean;
  mfa_enabled?: boolean;
  backup_codes_remaining?: number;
}

export interface LoginResult {
  mfaRequired?: boolean;
  challengeToken?: string;
}

interface AuthContextType {
  user: UserInfo | null;
  token: string | null;
  organizations: OrgInfo[];
  activeOrg: OrgInfo | null;
  demoMode: boolean;
  loading: boolean;
  authNotice: string | null;
  clearAuthNotice: () => void;
  login: (email: string, pass: string, mfaCode?: string) => Promise<LoginResult>;
  verifyMfaLogin: (challengeToken: string, code: string) => Promise<void>;
  register: (email: string, pass: string, name: string, orgName?: string) => Promise<void>;
  changePassword: (currentPassword: string, newPassword: string) => Promise<void>;
  logout: () => void;
  setActiveOrg: (org: OrgInfo) => void;
  setDemoModeState: (enabled: boolean) => void;
  refreshDemoMode: () => Promise<void>;
  refreshUserData: () => Promise<void>;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

function isJwtExpired(rawToken: string): boolean {
  try {
    const parts = rawToken.split(".");
    if (parts.length !== 3) return false;
    const base64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = base64.padEnd(base64.length + ((4 - (base64.length % 4)) % 4), "=");
    const payload = JSON.parse(atob(padded));
    if (typeof payload?.exp === "number") {
      return payload.exp * 1000 <= Date.now();
    }
    return false;
  } catch {
    return false;
  }
}

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const [user, setUser] = useState<UserInfo | null>(null);
  const [token, setToken] = useState<string | null>(null);
  const [organizations, setOrganizations] = useState<OrgInfo[]>([]);
  const [activeOrg, setActiveOrgState] = useState<OrgInfo | null>(null);
  const [demoMode, setDemoModeState] = useState(false);
  const [loading, setLoading] = useState(true);
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  const handlingUnauthorizedRef = useRef(false);

  const clearAuthNotice = useCallback(() => {
    setAuthNotice(null);
  }, []);

  const clearLocalSession = useCallback(() => {
    setUser(null);
    setToken(null);
    setOrganizations([]);
    setActiveOrgState(null);
    setDemoModeState(false);
    if (typeof window !== "undefined") {
      localStorage.removeItem("sentinel_token");
      localStorage.removeItem("sentinel_user");
      localStorage.removeItem("sentinel_orgs");
      localStorage.removeItem("sentinel_active_org");
      localStorage.removeItem("sentinel_active_org_obj");
    }
  }, []);

  const setActiveOrg = useCallback((org: OrgInfo) => {
    setActiveOrgState(org);
    setDemoModeState(Boolean(org.demo_mode_enabled));
    localStorage.setItem("sentinel_active_org", org.id);
    localStorage.setItem("sentinel_active_org_obj", JSON.stringify(org));
  }, []);

  const logout = useCallback(() => {
    const currentToken =
      typeof window !== "undefined" ? localStorage.getItem("sentinel_token") : null;
    if (currentToken) {
      fetchApi("/auth/logout", {
        method: "POST",
        skipUnauthorizedEvent: true,
        headers: { Authorization: `Bearer ${currentToken}` },
      }).catch(() => {});
    }
    clearLocalSession();
    router.push("/login");
  }, [clearLocalSession, router]);

  useEffect(() => {
    const savedToken = localStorage.getItem("sentinel_token");
    const savedUser = localStorage.getItem("sentinel_user");
    const savedOrgs = localStorage.getItem("sentinel_orgs");
    const savedActiveOrg = localStorage.getItem("sentinel_active_org_obj");

    if (savedToken && savedUser) {
      if (isJwtExpired(savedToken)) {
        clearLocalSession();
        setAuthNotice("Your session has expired. Please sign in again.");
      } else {
        try {
          setToken(savedToken);
          setUser(JSON.parse(savedUser));
          if (savedOrgs) {
            const parsedOrgs: OrgInfo[] = JSON.parse(savedOrgs);
            setOrganizations(parsedOrgs);
            if (savedActiveOrg) {
              const parsedActive: OrgInfo = JSON.parse(savedActiveOrg);
              setActiveOrgState(parsedActive);
              setDemoModeState(Boolean(parsedActive.demo_mode_enabled));
            } else if (parsedOrgs.length > 0) {
              setActiveOrg(parsedOrgs[0]);
            }
          }
        } catch {
          clearLocalSession();
        }
      }
    }
    setLoading(false);
  }, [clearLocalSession, setActiveOrg]);

  // Centralized 401 handler: prevents concurrent race conditions and clears stale/revoked tokens
  useEffect(() => {
    const onUnauthorized = () => {
      if (handlingUnauthorizedRef.current) return;
      const hasSession =
        typeof window !== "undefined" && Boolean(localStorage.getItem("sentinel_token"));
      if (!hasSession) return;
      handlingUnauthorizedRef.current = true;
      clearLocalSession();
      setAuthNotice("Your session expired or was revoked. Please sign in again.");
      router.push("/login");
      setTimeout(() => {
        handlingUnauthorizedRef.current = false;
      }, 1000);
    };

    window.addEventListener("sentinel:unauthorized", onUnauthorized);
    return () => window.removeEventListener("sentinel:unauthorized", onUnauthorized);
  }, [clearLocalSession, router]);

  const refreshDemoMode = useCallback(async () => {
    if (!activeOrg || !token) return;
    try {
      const res = await fetchApi("/demo-mode");
      setDemoModeState(Boolean(res?.demo_mode));
    } catch {
      // Preserve offline/mocked resilience; 401 is handled centrally via sentinel:unauthorized
    }
  }, [activeOrg, token]);

  useEffect(() => {
    if (!loading && activeOrg && token) {
      refreshDemoMode();
    }
  }, [loading, activeOrg, token, refreshDemoMode]);

  const _applyTokenSession = (res: any) => {
    handlingUnauthorizedRef.current = false;
    setAuthNotice(null);
    const authToken = res.access_token;
    const mustChangePassword = Boolean(res.must_change_password);
    const userData: UserInfo = {
      id: res.user_id,
      email: res.email,
      full_name: res.full_name,
      account_type: res.account_type,
      is_platform_admin: Boolean(res.is_platform_admin),
      must_change_password: mustChangePassword,
      mfa_enabled: Boolean(res.mfa_enabled),
    };
    const orgs: OrgInfo[] = res.organizations || [];

    setToken(authToken);
    setUser(userData);
    setOrganizations(orgs);

    localStorage.setItem("sentinel_token", authToken);
    localStorage.setItem("sentinel_user", JSON.stringify(userData));
    localStorage.setItem("sentinel_orgs", JSON.stringify(orgs));

    if (orgs.length > 0) {
      setActiveOrg(orgs[0]);
    }

    if (mustChangePassword) {
      router.push("/change-password");
    } else {
      router.push("/dashboard");
    }
  };

  const login = async (email: string, pass: string, mfaCode?: string): Promise<LoginResult> => {
    setAuthNotice(null);
    const res = await fetchApi("/auth/login", {
      method: "POST",
      body: JSON.stringify({
        email,
        password: pass,
        ...(mfaCode ? { mfa_code: mfaCode } : {}),
      }),
    });

    if (res.mfa_required && res.mfa_challenge_token) {
      return { mfaRequired: true, challengeToken: res.mfa_challenge_token };
    }

    _applyTokenSession(res);
    return { mfaRequired: false };
  };

  const verifyMfaLogin = async (challengeToken: string, code: string) => {
    setAuthNotice(null);
    const res = await fetchApi("/auth/mfa/verify-login", {
      method: "POST",
      body: JSON.stringify({ challenge_token: challengeToken, code }),
    });
    _applyTokenSession(res);
  };

  const register = async (email: string, pass: string, name: string, orgName?: string) => {
    setAuthNotice(null);
    const res = await fetchApi("/auth/register", {
      method: "POST",
      body: JSON.stringify({
        email,
        password: pass,
        full_name: name,
        organization_name: orgName || "Primary Security Operations",
      }),
    });
    _applyTokenSession(res);
  };

  const changePassword = async (currentPassword: string, newPassword: string) => {
    const res = await fetchApi("/auth/change-password", {
      method: "POST",
      body: JSON.stringify({
        current_password: currentPassword,
        new_password: newPassword,
      }),
    });

    if (res.access_token) {
      setToken(res.access_token);
      localStorage.setItem("sentinel_token", res.access_token);
    }

    if (user) {
      const updatedUser: UserInfo = {
        ...user,
        must_change_password: false,
      };
      setUser(updatedUser);
      localStorage.setItem("sentinel_user", JSON.stringify(updatedUser));
    }

    router.push("/dashboard");
  };

  const refreshUserData = async () => {
    if (!token) return;
    try {
      const [me, memberships] = await Promise.all([
        fetchApi("/auth/me").catch(() => null),
        fetchApi("/auth/memberships"),
      ]);
      if (me) {
        const updatedUser: UserInfo = {
          id: me.id,
          email: me.email,
          full_name: me.full_name,
          account_type: me.account_type,
          is_platform_admin: Boolean(me.is_platform_admin),
          must_change_password: Boolean(me.must_change_password),
          mfa_enabled: Boolean(me.mfa_enabled),
          backup_codes_remaining: Number(me.backup_codes_remaining || 0),
        };
        setUser(updatedUser);
        localStorage.setItem("sentinel_user", JSON.stringify(updatedUser));
      }
      const mappedOrgs: OrgInfo[] = memberships.map((m: any) => ({
        id: m.organization_id,
        name: m.organization_name,
        slug: m.organization_name.toLowerCase().replace(/[^a-z0-9]/g, "-"),
        role: m.role,
      }));
      setOrganizations(mappedOrgs);
      localStorage.setItem("sentinel_orgs", JSON.stringify(mappedOrgs));
    } catch {}
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        organizations,
        activeOrg,
        demoMode,
        loading,
        authNotice,
        clearAuthNotice,
        login,
        verifyMfaLogin,
        register,
        changePassword,
        logout,
        setActiveOrg,
        setDemoModeState,
        refreshDemoMode,
        refreshUserData,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error("useAuth must be used within an AuthProvider");
  }
  return context;
}
