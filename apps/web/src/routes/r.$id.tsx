import { useQuery } from '@tanstack/react-query';
import { createFileRoute, Link } from '@tanstack/react-router';
import { Loader2 } from 'lucide-react';
import { ProbeWorkspace, type WorkspaceTab } from '../components/ProbeWorkspace';
import { fetchSavedReport } from '../lib/api';

const VALID_TABS = new Set<WorkspaceTab>(['overview', 'compare', 'leak', 'fingerprint', 'agent']);

function validateTabSearch(search: Record<string, unknown>): { tab?: WorkspaceTab } {
  const raw = typeof search.tab === 'string' ? (search.tab as WorkspaceTab) : undefined;
  return raw && VALID_TABS.has(raw) ? { tab: raw } : {};
}

function SavedReportPage() {
  const { id } = Route.useParams();
  const { tab } = Route.useSearch();
  const navigate = Route.useNavigate();

  const { data, isLoading, error } = useQuery({
    queryKey: ['saved-report', id],
    queryFn: () => fetchSavedReport(id),
  });

  if (isLoading) {
    return (
      <div className="card-surface p-10 flex flex-col items-center gap-3 text-zinc-400">
        <Loader2 className="w-6 h-6 animate-spin text-emerald-400" />
        <div className="text-sm">正在加载 VPS 归档报告 ({id})...</div>
      </div>
    );
  }

  if (error || !data) {
    return (
      <div className="card-surface p-8 text-center space-y-3">
        <div className="text-sm text-rose-400">{(error as Error)?.message ?? '报告不存在'}</div>
        <Link
          to="/"
          className="inline-block px-4 py-1.5 rounded-lg bg-white/8 text-xs text-zinc-200 hover:bg-white/12 transition"
        >
          返回首页自检
        </Link>
      </div>
    );
  }

  return (
    <ProbeWorkspace
      mode="saved"
      savedReport={data}
      activeTab={tab ?? 'overview'}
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
