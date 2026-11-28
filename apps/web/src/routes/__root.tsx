import { useEffect, useRef, useState, type FormEvent } from 'react';
import { createRootRoute, Link, Outlet, useNavigate } from '@tanstack/react-router';
import { Search } from 'lucide-react';
import { useI18n } from '../lib/i18n';

function RootLayout() {
  const { lang, setLang } = useI18n();
  const navigate = useNavigate();
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [query, setQuery] = useState('');

  // Cmd/Ctrl + K focuses IP search bar
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        inputRef.current?.focus();
        inputRef.current?.select();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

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
    <div className="min-h-screen flex flex-col bg-white text-[#111111]">
      <header className="sticky top-0 z-40 bg-white/95 backdrop-blur-sm border-b border-neutral-200">
        <div className="w-full px-6 sm:px-10 h-14 flex items-center justify-between gap-4">
          <Link
            to="/"
            className="text-[18px] font-bold tracking-[-0.04em] text-[#111111] shrink-0"
          >
            ip-lens<span className="text-blue-600">.</span>
          </Link>

          <form onSubmit={handleSearch} className="flex-1 max-w-sm">
            <div className="relative flex items-center">
              <Search className="w-3.5 h-3.5 text-neutral-400 absolute left-3 pointer-events-none" />
              <input
                ref={inputRef}
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={lang === 'zh' ? '输入 IP，如 34.146.217.92' : '34.146.217.92'}
                className="w-full rounded-[2px] bg-[#f7f7f7] border border-neutral-200 focus:bg-white focus:border-neutral-900 focus:outline-none pl-8 pr-12 py-1.5 text-xs font-mono text-neutral-900 placeholder:text-neutral-400 transition"
              />
              <span className="pointer-events-none absolute right-2 text-[10px] font-mono text-neutral-400 border border-neutral-200 bg-white px-1.5 py-0.5 rounded-[2px]">
                ⌘K
              </span>
            </div>
          </form>

          <div className="flex items-center gap-3 sm:gap-4 shrink-0">
            <Link
              to="/"
              className="hidden md:inline-block text-[11px] font-mono tracking-[0.06em] uppercase text-neutral-600 hover:text-neutral-950 transition"
            >
              {lang === 'zh' ? '本机检测' : 'SELF IP'}
            </Link>
            <a
              href="/agent.sh"
              target="_blank"
              rel="noreferrer"
              className="hidden md:inline-block text-[11px] font-mono tracking-[0.06em] uppercase text-neutral-600 hover:text-neutral-950 transition"
            >
              {lang === 'zh' ? 'VPS 探针' : 'AGENT.SH'}
            </a>

            {/* Bilingual switcher */}
            <div
              className="inline-flex items-center border border-neutral-200 rounded-[2px] bg-[#f7f7f7] p-0.5 text-[10px] font-mono"
              role="group"
              aria-label={lang === 'zh' ? '切换语言' : 'Language switcher'}
            >
              <button
                type="button"
                onClick={() => setLang('zh')}
                className={`px-2 py-0.5 rounded-[1px] transition ${
                  lang === 'zh'
                    ? 'bg-neutral-900 text-white font-semibold'
                    : 'text-neutral-500 hover:text-neutral-900'
                }`}
              >
                中文
              </button>
              <button
                type="button"
                onClick={() => setLang('en')}
                className={`px-2 py-0.5 rounded-[1px] transition ${
                  lang === 'en'
                    ? 'bg-neutral-900 text-white font-semibold'
                    : 'text-neutral-500 hover:text-neutral-900'
                }`}
              >
                EN
              </button>
            </div>

            <button
              type="button"
              onClick={() =>
                void navigate({ to: '/ip/$addr', params: { addr: query.trim() || '1.1.1.1' } })
              }
              className="px-3.5 py-1.5 rounded-[2px] bg-[#111111] hover:bg-blue-600 text-white text-[11px] font-mono font-medium tracking-[0.06em] uppercase transition"
            >
              {lang === 'zh' ? '查询' : 'INSPECT'}
            </button>
          </div>
        </div>
      </header>

      <main className="flex-1 w-full">
        <Outlet />
      </main>

      <footer className="border-t border-neutral-200 py-5 px-5 sm:px-8 text-[11px] font-mono text-neutral-400 flex flex-wrap items-center justify-between gap-2 max-w-[1440px] w-full mx-auto">
        <span>
          {lang === 'zh'
            ? 'ip-lens. — 自建开发者 IP 质量与 AI 稳定度检测平台'
            : 'ip-lens. — Self-hosted developer IP intelligence & AI readiness'}
        </span>
        <span>Fastify v5 · TypeBox · React 19 · TanStack Router</span>
      </footer>
    </div>
  );
}

export const Route = createRootRoute({
  component: RootLayout,
});
