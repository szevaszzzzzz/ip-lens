import { useQuery } from '@tanstack/react-query';
import { createFileRoute, Link } from '@tanstack/react-router';
import { Loader2 } from 'lucide-react';
import { ProbeWorkspace, type WorkspaceTab } from '../components/ProbeWorkspace';
import { fetchSavedReport } from '../lib/api';
import { useI18n } from '../lib/i18n';

const VALID_TABS = new Set<WorkspaceTab>(['risk', 'geo', 'agent']);

function validateTabSearch(search: Record<string, unknown>): { tab?: WorkspaceTab } {
  const raw = typeof search.tab === 'string' ? (search.tab as WorkspaceTab) : undefined;
  return raw && VALID_TABS.has(raw) ? { tab: raw } : {};
}

function SavedReportPage() {
  const { lang } = useI18n();
  const { id } = Route.useParams();
  const { tab } = Route.useSearch();
  const navigate = Route.useNavigate();

  const { data, isLoading, error } = useQuery({
    queryKey: ['saved-report', id],
    queryFn: () => fetchSavedReport(id),
  });

  if (isLoading) {
    return (
      <div className="surface-card p-10 flex flex-col items-center gap-3 text-slate-500">
        <Loader2 className="w-6 h-6 animate-spin text-blue-600" />
        <div className="text-sm font-mono">
          {lang === 'zh'
            ? `正在加载 VPS 归档报告 (${id})...`
            : `Loading archived VPS report (${id})...`}
        </div>
      </div>
    );
  }

  if (error || !data) {
    return (
      <div className="surface-card p-8 text-center space-y-3">
        <div className="text-sm text-rose-600">
          {lang === 'zh'
            ? ((error as Error)?.message ?? '报告不存在或已过期清理')
            : 'Report not found or expired'}
        </div>
        <Link
          to="/"
          className="inline-block px-4 py-1.5 rounded-[2px] bg-neutral-900 text-xs font-mono text-white hover:bg-blue-600 transition"
        >
          {lang === 'zh' ? '返回首页自检' : 'Back to Self Check'}
        </Link>
      </div>
    );
  }

  return (
    <ProbeWorkspace
      mode="saved"
      savedReport={data}
      activeTab={tab ?? 'risk'}
      onTabChange={(next: WorkspaceTab) =>
        void navigate({ search: (prev) => ({ ...prev, tab: next }), replace: true })
      }
    />
  );
}

export const Route = createFileRoute('/r/$id')({
  validateSearch: validateTabSearch,
  component: SavedReportPage,
});
