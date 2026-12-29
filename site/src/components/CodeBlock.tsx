import { useState } from 'react';

import { type CodeLang, detectLang, tokenize } from '../lib/highlight';

function HighlightedCode({ code, lang }: { code: string; lang: CodeLang }) {
  const tokens = tokenize(code, lang);
  let offset = 0;

  return (
    <>
      {tokens.map((tok) => {
        const key = `${offset}-${tok.kind}`;
        offset += tok.text.length;
        if (tok.kind === 'plain') return tok.text;
        return (
          <span key={key} className={`tok tok--${tok.kind}`}>
            {tok.text}
          </span>
        );
      })}
    </>
  );
}

export function CodeBlock({ title, code, lang }: { title: string; code: string; lang?: CodeLang }) {
  const [copied, setCopied] = useState(false);
  const resolvedLang = lang ?? detectLang(title);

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
        <code>
          <HighlightedCode code={code} lang={resolvedLang} />
        </code>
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
        <HighlightedCode code={command} lang="shell" />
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

export { HighlightedCode };
