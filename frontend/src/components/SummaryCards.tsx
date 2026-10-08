type Props = {
  surfaces: number;
  threats: number;
  trees: number;
  tests: number;
  executed: number;
};

export function SummaryCards({ surfaces, threats, trees, tests, executed }: Props) {
  return (
    <div className="summary-cards">
      <article>
        <span className="card-icon" aria-hidden="true" />
        <h3>Attack Surfaces</h3>
        <p className="count">{surfaces}</p>
        <p className="muted">Candidate interaction points</p>
      </article>
      <article>
        <span className="card-icon" aria-hidden="true" />
        <h3>Candidate Threats</h3>
        <p className="count">{threats}</p>
        <p className="muted">Not confirmed findings</p>
      </article>
      <article>
        <span className="card-icon" aria-hidden="true" />
        <h3>Attack Trees</h3>
        <p className="count">{trees}</p>
        <p className="muted">From candidate threats</p>
      </article>
      <article>
        <span className="card-icon" aria-hidden="true" />
        <h3>Security Tests</h3>
        <p className="count">{tests}</p>
        <p className="muted">
          {tests} specs, {executed} validation results
        </p>
      </article>
    </div>
  );
}
