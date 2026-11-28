import type { ReactNode } from 'react';

export function ServiceLogo({ id, blocked }: { id: string; blocked?: boolean }): ReactNode {
  const cls = `w-4 h-4 shrink-0 ${blocked ? 'opacity-45' : 'opacity-90'}`;
  switch (id) {
    case 'chatgpt':
      return (
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" className={cls}>
          <circle cx="12" cy="12" r="9" />
          <path d="M12 7v10M7.5 9.5l9 5M16.5 9.5l-9 5" />
        </svg>
      );
    case 'claude':
      return (
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className={cls}>
          <path d="M12 3v18M3 12h18M5.6 5.6l12.8 12.8M18.4 5.6L5.6 18.4" />
        </svg>
      );
    case 'gemini':
      return (
        <svg viewBox="0 0 24 24" fill="currentColor" className={cls}>
          <path d="M12 2c.7 5.2 4.8 9.3 10 10-5.2.7-9.3 4.8-10 10-.7-5.2-4.8-9.3-10-10 5.2-.7 9.3-4.8 10-10Z" />
        </svg>
      );
    case 'netflix':
      return (
        <svg viewBox="0 0 24 24" fill="currentColor" className={cls}>
          <path d="M6 3h3.2l5.6 12.6V3H18v18h-3.2L9.2 8.4V21H6V3Z" />
        </svg>
      );
    case 'disneyplus':
      return (
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" className={cls}>
          <path d="M4 15c2-6 14-6 16 0" />
          <path d="M9 11v7M15 11v4M13 13h4" />
        </svg>
      );
    case 'primevideo':
      return (
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" className={cls}>
          <circle cx="12" cy="12" r="9" />
          <path d="M10 8.5l6 3.5-6 3.5v-7Z" fill="currentColor" />
        </svg>
      );
    case 'reddit':
      return (
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" className={cls}>
          <circle cx="12" cy="14" r="6" />
          <circle cx="9.5" cy="13.5" r="1" fill="currentColor" />
          <circle cx="14.5" cy="13.5" r="1" fill="currentColor" />
          <path d="M12 8l1.5-4L17 5" />
          <circle cx="18" cy="5" r="1.2" />
        </svg>
      );
    case 'tiktok':
      return (
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" className={cls}>
          <path d="M14 4v11.2a3.8 3.8 0 1 1-3-3.7" />
          <path d="M14 4c.8 2.4 2.8 4 5 4.2" />
        </svg>
      );
    case 'youtube':
      return (
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" className={cls}>
          <rect x="3" y="6" width="18" height="12" rx="3.5" />
          <path d="M10.5 9.5l4.5 2.5-4.5 2.5v-5Z" fill="currentColor" />
        </svg>
      );
    default:
      return (
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" className={cls}>
          <circle cx="12" cy="12" r="8" />
        </svg>
      );
  }
}
