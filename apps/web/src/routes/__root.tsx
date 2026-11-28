import { useState, type FormEvent } from 'react';
import { createRootRoute, Link, Outlet, useNavigate } from '@tanstack/react-router';
import { Radar, Search } from 'lucide-react';

function RootLayout() {
  const navigate = useNavigate();
  const [query, setQuery] = useState('');

  const handleSearch = (e: FormEvent) => {
    e.preventDefault();
    const cleaned = query.trim();
    if (!cleaned) {
      void navigate({ to: '/' });
      return;
    }
    void navigate({ to: '/ip/$addr', params: { addr: cleaned } });
  };

  return (
    <div className="min-h-screen flex flex-col bg-[#0b0d10] text-zinc-100">
      <header className="sticky top-0 z-30 backdrop-blur-md bg-[#0b0d10]/85 border-b border-white/8">
        <div className="max-w-4xl mx-auto px-4 h-15 flex items-center justify-between gap-4">
          <Link to="/" className="flex items-center gap-2.5 shrink-0">
            <div className="w-8 h-8 rounded-lg bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center">
              <Radar className="w-4 h-4 text-emerald-400" />
            </div>
            <div>
              <div className="text-sm font-semibold tracking-tight text-zinc-100 leading-none">
                IP-Lens
              </div>
              <div className="text-[10px] text-zinc-500 mt-0.5">轻量化全维 IP 质量探测</div>
            </div>
          </Link>

          <form onSubmit={handleSearch} className="flex-1 max-w-md flex items-center gap-2">
            <div className="relative flex-1">
              <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="输入任意 IPv4 / IPv6 地址深度探测..."
                className="w-full rounded-xl bg-[#13161c] border border-white/10 focus:border-emerald-500/50 focus:outline-none pl-9 pr-3 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-500 font-mono transition"
              />
            </div>
            <button
              type="submit"
              className="shrink-0 rounded-xl bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/30 px-3.5 py-1.5 text-xs font-medium text-emerald-300 transition"
            >
              探测
            </button>
          </form>
        </div>
      </header>

      <main className="flex-1 max-w-4xl w-full mx-auto px-4 py-6">
        <Outlet />
      </main>

      <footer className="border-t border-white/6 py-4 text-center text-[11px] text-zinc-500">
        IP-Lens · Fastify v5 + React 19 + TanStack Router · 自建轻量化 IP 纯净度与网络环境探测引擎
      </footer>
    </div>
  );
}

export const Route = createRootRoute({
  component: RootLayout,
});
