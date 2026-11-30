import { useEffect, useRef, useState, type FormEvent } from 'react';
import { createRootRoute, Link, Outlet, useNavigate } from '@tanstack/react-router';
import { Search } from 'lucide-react';
import { useI18n } from '../lib/i18n';

function RootLayout() {
  const { lang, setLang } = useI18n();
  const navigate = useNavigate();
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [query, setQuery] = useState('');
  const zh = lang === 'zh';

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
      <header className="sticky top-0 z-40 border-b border-slate-200 bg-slate-50/95 backdrop-blur-sm">
        <div className="mx-auto flex h-14 w-full max-w-[1120px] items-center gap-2.5 px-4 sm:gap-4 sm:px-6 lg:gap-7">
          <Link
            to="/"
            className="shrink-0 text-lg font-bold tracking-[-0.04em] text-neutral-950 focus-visible:outline-2 focus-visible:outline-blue-600"
          >
            ip-lens<span className="text-blue-600">.</span>
          </Link>

          <nav aria-label={zh ? '主导航' : 'Main navigation'} className="hidden shrink-0 items-center gap-6 text-xs font-medium text-slate-700 md:flex">
            <Link
              to="/"
              activeOptions={{ exact: true }}
              activeProps={{ className: 'text-blue-700' }}
              className="whitespace-nowrap transition hover:text-blue-700 focus-visible:outline-2 focus-visible:outline-blue-600"
            >
              {zh ? '本机检测' : 'Self IP'}
            </Link>
            <a
              href="/agent.sh"
              target="_blank"
              rel="noreferrer"
              className="whitespace-nowrap transition hover:text-blue-700 focus-visible:outline-2 focus-visible:outline-blue-600"
            >
              {zh ? 'VPS 探针' : 'VPS probe'}
            </a>
          </nav>

          <form id="ip-search" onSubmit={handleSearch} role="search" className="ml-auto min-w-0 flex-1 md:max-w-[238px]">
            <div className="relative flex items-center">
              <Search aria-hidden="true" className="pointer-events-none absolute left-2.5 hidden size-3.5 text-slate-500 min-[420px]:block" />
              <input
                ref={inputRef}
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                aria-label={zh ? 'IP 地址' : 'IP address'}
                aria-keyshortcuts="Meta+K Control+K"
                placeholder={zh ? '输入 IP 地址' : 'Enter an IP'}
                className="h-8 w-full min-w-0 rounded-xs border border-slate-200 bg-white/70 px-2 font-mono text-xs text-slate-900 placeholder:text-slate-500 focus:border-blue-600 focus:bg-white focus:outline-none min-[420px]:pl-8 sm:pr-11"
              />
              <kbd aria-hidden="true" className="pointer-events-none absolute right-2 hidden rounded-xs border border-slate-200 px-1 font-mono text-[10px] text-slate-500 sm:block">
                ⌘K
              </kbd>
            </div>
          </form>

          <div className="flex shrink-0 items-center gap-2 sm:gap-4">
            <div
              className="inline-flex items-center gap-px rounded-xs border border-slate-200 bg-slate-100 p-0.5 font-mono text-[10px]"
              role="group"
              aria-label={zh ? '切换语言' : 'Language switcher'}
            >
              <button
                type="button"
                onClick={() => setLang('zh')}
                aria-pressed={zh}
                className={`rounded-[1px] px-1.5 py-1 transition focus-visible:outline-2 focus-visible:outline-blue-600 sm:px-2 ${
                  zh
                    ? 'bg-white font-semibold text-blue-700 shadow-xs'
                    : 'text-slate-600 hover:text-slate-950'
                }`}
              >
                中文
              </button>
              <button
                type="button"
                onClick={() => setLang('en')}
                aria-pressed={!zh}
                className={`rounded-[1px] px-1.5 py-1 transition focus-visible:outline-2 focus-visible:outline-blue-600 sm:px-2 ${
                  !zh
                    ? 'bg-white font-semibold text-blue-700 shadow-xs'
                    : 'text-slate-600 hover:text-slate-950'
                }`}
              >
                EN
              </button>
            </div>

            <button
              type="submit"
              form="ip-search"
              aria-label={zh ? '查询' : 'Inspect'}
              className="inline-flex h-8 min-w-8 items-center justify-center rounded-xs bg-neutral-900 text-xs font-medium whitespace-nowrap text-white transition hover:bg-blue-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 min-[420px]:px-3.5"
            >
              <Search aria-hidden="true" className="size-4 min-[420px]:hidden" />
              <span className="hidden min-[420px]:inline">{zh ? '查询' : 'Inspect'}</span>
            </button>
          </div>
        </div>
      </header>

      <main className="flex-1 w-full">
        <Outlet />
      </main>

    </div>
  );
}

export const Route = createRootRoute({
  component: RootLayout,
});
