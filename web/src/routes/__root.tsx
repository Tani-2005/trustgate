import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  Outlet,
  Link,
  createRootRouteWithContext,
  useRouter,
  HeadContent,
  Scripts,
  type ErrorComponentProps,
} from "@tanstack/react-router";
import { useEffect, type ReactNode } from "react";

import appCss from "../styles.css?url";
import { ServiceProvider } from "../components/service-context";
import { TrustGateMark } from "../components/trustgate-logo";
import { reportLovableError } from "../lib/lovable-error-reporting";

function NotFoundComponent() {
  return (
    <div className="flex min-h-screen items-center justify-center bg-[#f4f6fa] px-4">
      <div className="panel max-w-md p-8 text-center">
        <div className="mx-auto mb-4 flex justify-center">
          <TrustGateMark size={44} />
        </div>
        <h1 className="mono text-5xl font-bold text-slate-900">404</h1>
        <h2 className="mt-2 text-lg font-semibold text-slate-900">Page not found</h2>
        <p className="mt-2 text-sm text-slate-600">
          TrustGate exposes strictly three top-level screens: Consents, Status &amp; Check, and Ops &amp; Proof.
        </p>
        <div className="mt-6">
          <Link to="/" className="btn btn--primary">
            Return to Consents
          </Link>
        </div>
      </div>
    </div>
  );
}

function ErrorComponent({ error, reset }: ErrorComponentProps) {
  console.error(error);
  const router = useRouter();
  useEffect(() => {
    reportLovableError(error, { boundary: "tanstack_root_error_component" });
  }, [error]);

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#f4f6fa] px-4">
      <div className="panel max-w-md p-8 text-center">
        <div className="mx-auto mb-4 flex justify-center">
          <TrustGateMark size={44} />
        </div>
        <h1 className="text-lg font-semibold text-slate-900">
          TrustGate failed to render
        </h1>
        <p className="mt-2 text-sm text-slate-600">
          An unexpected UI error occurred. No consent decision has been assumed or bypassed.
        </p>
        <div className="mt-6 flex flex-wrap justify-center gap-2">
          <button
            type="button"
            onClick={() => {
              router.invalidate();
              reset();
            }}
            className="btn btn--primary"
          >
            Try again
          </button>
          <a href="/" className="btn btn--secondary">
            Go home
          </a>
        </div>
      </div>
    </div>
  );
}

export const Route = createRootRouteWithContext<{ queryClient: QueryClient }>()({
  head: () => ({
    meta: [
      { charSet: "utf-8" },
      { name: "viewport", content: "width=device-width, initial-scale=1" },
      { title: "TrustGate — DPDP Consent Operations" },
      {
        name: "description",
        content: "AI-Assisted DPDP Consent Management Console for Indian Banks and CBS Vendors.",
      },
    ],
    links: [
      { rel: "preconnect", href: "https://fonts.googleapis.com" },
      { rel: "preconnect", href: "https://fonts.gstatic.com", crossOrigin: "anonymous" },
      {
        rel: "stylesheet",
        href: "https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap",
      },
      { rel: "stylesheet", href: appCss },
      { rel: "icon", href: "/favicon.svg", type: "image/svg+xml" },
    ],
  }),
  shellComponent: RootShell,
  component: RootComponent,
  notFoundComponent: NotFoundComponent,
  errorComponent: ErrorComponent,
});

function RootShell({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <head>
        <HeadContent />
      </head>
      <body>
        {children}
        <Scripts />
      </body>
    </html>
  );
}

function RootComponent() {
  const { queryClient } = Route.useRouteContext();

  return (
    <QueryClientProvider client={queryClient}>
      <ServiceProvider>
        <Outlet />
      </ServiceProvider>
    </QueryClientProvider>
  );
}
