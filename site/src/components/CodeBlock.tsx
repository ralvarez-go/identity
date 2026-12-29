import { useState } from 'react';

export function CodeBlock({ title, code }: { title: string; code: string }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="code-block">
      <div className="code-block__head">
        <span>{title}</span>
        <button
          type="button"
          className={`copy-btn${copied ? ' copy-btn--done' : ''}`}
          onClick={handleCopy}
          aria-label={`Copy ${title}`}
        >
          {copied ? 'Copied' : 'Copy'}
        </button>
      </div>
      {/* biome-ignore lint/a11y/noNoninteractiveTabindex: scrollable code regions must be keyboard-reachable */}
      <pre className="code-block__pre" tabIndex={0}>
        <code>{code}</code>
      </pre>
    </div>
  );
}

export function InstallBar({ command }: { command: string }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(command);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="install-bar">
      <code>
        <span className="install-bar__prompt" aria-hidden="true">
          $
        </span>
        {command}
      </code>
      <button
        type="button"
        className={`copy-btn${copied ? ' copy-btn--done' : ''}`}
        onClick={handleCopy}
        aria-label="Copy install command"
      >
        {copied ? 'Copied' : 'Copy'}
      </button>
    </div>
  );
}
