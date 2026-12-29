/**
 * Optical corner-bracket viewport frame shared by hero/diagram stages.
 */
export function CornerFrame({ className }: { className?: string }) {
  const classes = ['corner-frame', className].filter(Boolean).join(' ');
  return (
    <div className={classes} aria-hidden="true">
      <span className="corner-frame__corner corner-frame__corner--tl" />
      <span className="corner-frame__corner corner-frame__corner--tr" />
      <span className="corner-frame__corner corner-frame__corner--bl" />
      <span className="corner-frame__corner corner-frame__corner--br" />
    </div>
  );
}
