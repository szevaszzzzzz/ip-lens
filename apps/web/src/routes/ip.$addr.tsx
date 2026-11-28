import { createFileRoute } from '@tanstack/react-router';
import { ProbeWorkspace, type WorkspaceTab } from '../components/ProbeWorkspace';

const VALID_TABS = new Set<WorkspaceTab>(['risk', 'geo', 'agent']);

function validateTabSearch(search: Record<string, unknown>): { tab?: WorkspaceTab } {
  const raw = typeof search.tab === 'string' ? (search.tab as WorkspaceTab) : undefined;
  return raw && VALID_TABS.has(raw) ? { tab: raw } : {};
}

function IpLookupPage() {
  const { addr } = Route.useParams();
  const { tab } = Route.useSearch();
  const navigate = Route.useNavigate();

  return (
    <ProbeWorkspace
      mode="ip"
      targetIp={addr}
      activeTab={tab ?? 'risk'}
      onTabChange={(next: WorkspaceTab) =>
        void navigate({ search: (prev) => ({ ...prev, tab: next }), replace: true })
      }
    />
  );
}

export const Route = createFileRoute('/ip/$addr')({
  validateSearch: validateTabSearch,
  component: IpLookupPage,
});
