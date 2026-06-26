"use client";

import { useEffect, useState } from "react";
import { LandingPage } from "@/components/LandingPage";
import { Dashboard } from "@/components/Dashboard";

type View = "home" | "dashboard";

export function SecureScopeApp() {
  const [view, setView] = useState<View>("home");

  // Keep the browser back/forward buttons in sync with the in-app view switch.
  useEffect(() => {
    if (typeof window === "undefined") return;
    if (window.location.hash === "#app") setView("dashboard");
    const onPop = () => setView(window.location.hash === "#app" ? "dashboard" : "home");
    window.addEventListener("hashchange", onPop);
    return () => window.removeEventListener("hashchange", onPop);
  }, []);

  function launch() {
    setView("dashboard");
    if (typeof window !== "undefined") {
      window.history.pushState(null, "", "#app");
      window.scrollTo(0, 0);
    }
  }

  function home() {
    setView("home");
    if (typeof window !== "undefined") {
      window.history.pushState(null, "", "#product");
      window.scrollTo(0, 0);
    }
  }

  if (view === "dashboard") {
    return <Dashboard onHome={home} />;
  }
  return <LandingPage onLaunch={launch} />;
}
