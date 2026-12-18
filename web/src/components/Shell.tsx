import { useCallback, useEffect, useState, type ComponentType, type SVGProps } from "react";
import { Link, Outlet, useLocation, useNavigate, type Location } from "react-router-dom";
import {
  Squares2X2Icon,
  BriefcaseIcon,
  FolderIcon,
  ClockIcon,
  Cog6ToothIcon,
  ArrowRightStartOnRectangleIcon,
  Bars3Icon,
  XMarkIcon,
  PlusIcon,
  QueueListIcon,
  CodeBracketIcon,
  GlobeAltIcon,
  KeyIcon,
  UserCircleIcon,
  ChevronDoubleLeftIcon,
  ChevronDoubleRightIcon,
} from "@heroicons/react/24/outline";
import { RightPanelProvider } from "./RightPanel";
import { useAuth } from "../auth/AuthContext";
import { ErrorBoundary } from "./ui/ErrorBoundary";
import { greyboxEnabled, useGreyboxConfig } from "../features/greybox/useGreyboxConfig";

interface NavItem {
  to: string;
  label: string;
  icon: ComponentType<SVGProps<SVGSVGElement>>;
  /** Query-aware active test (NavLink ignores the search string). */
  active: (loc: Location) => boolean;
  indent?: boolean;
}
interface NavGroup {
  heading?: string;
  items: NavItem[];
}

const mode = (loc: Location) => new URLSearchParams(loc.search).get("mode");
const under = (loc: Location, prefix: string) =>
  loc.pathname === prefix || loc.pathname.startsWith(`${prefix}/`);

function buildNav(isAdmin: boolean, greybox: boolean): NavGroup[] {
  return [
    {
      items: [{ to: "/", label: "Overview", icon: Squares2X2Icon, active: (l) => l.pathname === "/" }],
    },
    {
      heading: "Analyses",
      items: [
        {
          to: "/analyses",
          label: "All analyses",
          icon: QueueListIcon,
          active: (l) => l.pathname === "/analyses" && mode(l) !== "greybox" && mode(l) !== "whitebox",
        },
        // White-box keeps its existing pages: Runs, with Jobs and Schedules nested.
        {
          to: "/runs",
          label: "White-box",
          icon: CodeBracketIcon,
          active: (l) => under(l, "/runs") || (l.pathname === "/analyses" && mode(l) === "whitebox"),
        },
        { to: "/jobs", label: "Jobs", icon: BriefcaseIcon, active: (l) => under(l, "/jobs"), indent: true },
        { to: "/schedules", label: "Schedules", icon: ClockIcon, active: (l) => under(l, "/schedules"), indent: true },
        ...(greybox
          ? [{
              // Target-centric landing page; runs are reachable from each target and /analyses.
              to: "/greybox",
              label: "Grey-box",
              icon: GlobeAltIcon,
              active: (l: Location) => (l.pathname === "/analyses" && mode(l) === "greybox") || under(l, "/greybox"),
            }]
          : []),
      ],
    },
    {
      items: [{ to: "/repos", label: "Repositories", icon: FolderIcon, active: (l) => under(l, "/repos") }],
      // Findings (/findings) joins this group in M5, when the unified index exists.
    },
    {
      heading: "Settings",
      items: [
        { to: "/settings/credentials", label: "Credentials", icon: KeyIcon, active: (l) => under(l, "/settings/credentials") },
        { to: "/account", label: "Account", icon: UserCircleIcon, active: (l) => under(l, "/account") },
        ...(isAdmin
          ? [{ to: "/admin", label: "Admin", icon: Cog6ToothIcon, active: (l: Location) => under(l, "/admin") }]
          : []),
      ],
    },
  ];
}

const NAV_COLLAPSED_KEY = "vigilo.nav.collapsed";

function readCollapsed(): boolean {
  try {
    return localStorage.getItem(NAV_COLLAPSED_KEY) === "1";
  } catch {
    return false;
  }
}

/**
 * The nav links. `collapsed` renders the 64 px icon rail: icons only, each link named by
 * aria-label with the label as its tooltip, group headings replaced by a hairline.
 */
function SideNav({ groups, onNavigate, collapsed = false }: { groups: NavGroup[]; onNavigate?: () => void; collapsed?: boolean }) {
  const loc = useLocation();
  const newActive = loc.pathname === "/analyses/new";
  return (
    <>
      {collapsed ? (
        <Link
          to="/analyses/new"
          onClick={onNavigate}
          className={`btn-primary mb-4 h-9 w-full justify-center px-0 ${newActive ? "ring-2 ring-accent/30" : ""}`}
          aria-current={newActive ? "page" : undefined}
          aria-label="New analysis"
          title="New analysis"
        >
          <PlusIcon className="h-5 w-5" aria-hidden="true" />
        </Link>
      ) : (
        <Link
          to="/analyses/new"
          onClick={onNavigate}
          className={`btn-primary mb-4 w-full justify-center ${newActive ? "ring-2 ring-accent/30" : ""}`}
          aria-current={newActive ? "page" : undefined}
        >
          <PlusIcon className="h-4 w-4" /> New analysis
        </Link>
      )}
      <div className="flex flex-col gap-3">
        {groups.map((g, gi) => (
          <div key={g.heading ?? gi}>
            {g.heading &&
              (collapsed ? (
                <hr className="mx-2 mb-2 border-line" aria-hidden="true" />
              ) : (
                <p className="mb-1 px-3 text-[11px] font-semibold uppercase tracking-wide text-slate" id={`nav-h-${gi}`}>
                  {g.heading}
                </p>
              ))}
            <ul
              className="flex flex-col gap-0.5"
              aria-labelledby={g.heading && !collapsed ? `nav-h-${gi}` : undefined}
              aria-label={g.heading && collapsed ? g.heading : undefined}
            >
              {g.items.map((n) => {
                const isActive = n.active(loc);
                return (
                  <li key={n.to}>
                    <Link
                      to={n.to}
                      onClick={onNavigate}
                      aria-current={isActive ? "page" : undefined}
                      aria-label={collapsed ? n.label : undefined}
                      title={collapsed ? n.label : undefined}
                      className={[
                        "flex items-center rounded-md py-2 text-sm transition",
                        collapsed ? "justify-center px-0" : n.indent ? "gap-3 pl-9 pr-3" : "gap-3 px-3",
                        isActive ? "bg-canvas font-medium text-ink" : "text-slate hover:bg-canvas hover:text-ink",
                      ].join(" ")}
                    >
                      <n.icon className={n.indent && !collapsed ? "h-4 w-4" : collapsed && n.indent ? "h-[18px] w-[18px]" : "h-5 w-5"} aria-hidden="true" />
                      {!collapsed && n.label}
                    </Link>
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
      </div>
    </>
  );
}

export function Shell() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const cfg = useGreyboxConfig();
  const groups = buildNav(user?.role === "admin", greyboxEnabled(cfg));
  const [menuOpen, setMenuOpen] = useState(false);
  const [collapsed, setCollapsed] = useState(readCollapsed);
  const [panelEl, setPanelEl] = useState<HTMLElement | null>(null);
  const panelRef = useCallback((el: HTMLElement | null) => setPanelEl(el), []);

  const toggleCollapsed = () =>
    setCollapsed((c) => {
      try {
        localStorage.setItem(NAV_COLLAPSED_KEY, c ? "0" : "1");
      } catch {
        /* private mode: the choice lasts for this page only */
      }
      return !c;
    });

  // Close the mobile menu on navigation and with Escape.
  useEffect(() => setMenuOpen(false), [location.pathname, location.search]);
  useEffect(() => {
    if (!menuOpen) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setMenuOpen(false);
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [menuOpen]);

  return (
    <div className="min-h-screen bg-canvas">
      <header className="sticky top-0 z-40 flex h-14 items-center justify-between border-b border-line bg-surface px-4 sm:px-6">
        <div className="flex items-center gap-2">
          <button
            type="button"
            className="rounded-md p-1.5 text-slate hover:bg-canvas hover:text-ink md:hidden"
            aria-label={menuOpen ? "Close navigation" : "Open navigation"}
            aria-expanded={menuOpen}
            aria-controls="mobile-nav"
            onClick={() => setMenuOpen((o) => !o)}
          >
            {menuOpen ? <XMarkIcon className="h-5 w-5" /> : <Bars3Icon className="h-5 w-5" />}
          </button>
          <span className="font-display text-lg font-semibold tracking-tight">Vigilo</span>
        </div>
        <div className="flex items-center gap-3 text-sm text-slate">
          <Link to="/account" className="mono hidden hover:text-ink sm:inline" title="Account settings">{user?.email}</Link>
          <button className="btn-ghost py-1" onClick={() => { logout(); navigate("/login"); }}>
            <ArrowRightStartOnRectangleIcon className="h-4 w-4" /> Sign out
          </button>
        </div>
      </header>
      <div className="flex">
        <nav
          aria-label="Main"
          className={`sticky top-14 hidden h-[calc(100vh-3.5rem)] shrink-0 flex-col border-r border-line bg-surface md:flex ${collapsed ? "w-16" : "w-56"}`}
        >
          <div className={`min-h-0 flex-1 overflow-y-auto ${collapsed ? "px-2.5 py-3" : "p-3"}`}>
            <SideNav groups={groups} collapsed={collapsed} />
          </div>
          <div className={`flex py-2 ${collapsed ? "justify-center" : "justify-end px-3"}`}>
            <button
              type="button"
              onClick={toggleCollapsed}
              aria-label={collapsed ? "Expand navigation" : "Collapse navigation"}
              title={collapsed ? "Expand navigation" : "Collapse navigation"}
              aria-expanded={!collapsed}
              className="rounded p-1 text-slate/70 transition hover:bg-canvas hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/30"
            >
              {collapsed ? (
                <ChevronDoubleRightIcon className="h-4 w-4" aria-hidden="true" />
              ) : (
                <ChevronDoubleLeftIcon className="h-4 w-4" aria-hidden="true" />
              )}
            </button>
          </div>
        </nav>
        {menuOpen && (
          <div className="fixed inset-0 top-14 z-40 md:hidden">
            <div className="absolute inset-0 bg-ink/30" onClick={() => setMenuOpen(false)} aria-hidden="true" />
            <nav id="mobile-nav" aria-label="Main" className="relative h-full w-64 overflow-y-auto border-r border-line bg-surface p-3 shadow-xl">
              <SideNav groups={groups} onNavigate={() => setMenuOpen(false)} />
            </nav>
          </div>
        )}
        <main className="min-w-0 flex-1 p-4 sm:p-8">
          <RightPanelProvider value={panelEl}>
            <ErrorBoundary key={location.pathname} label="this page">
              <Outlet />
            </ErrorBoundary>
          </RightPanelProvider>
        </main>
        {/* Right-panel slot (see RightPanel.tsx): empty = zero width. On lg+ an open panel
            sits here, sticky under the header, and pushes <main>; below lg the panel is a
            fixed overlay drawer, so the slot keeps no width. */}
        <div ref={panelRef} className="sticky top-14 h-[calc(100vh-3.5rem)] shrink-0 empty:hidden" />
      </div>
    </div>
  );
}
