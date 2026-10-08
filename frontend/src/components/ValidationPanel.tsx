import type { TestResult } from "../types/analysis";
import { formatTestStatus } from "../utils/format";

type Props = {
  requested: boolean;
  results: TestResult[];
  onSelect: (result: TestResult) => void;
};

export function ValidationPanel({ requested, results, onSelect }: Props) {
  if (!requested) {
    return <p>Validation not requested.</p>;
  }
  if (results.length === 0) {
    return <p className="muted">Validation was requested, but no test results were returned.</p>;
  }
  return (
    <section>
      <p className="muted">
        INCONCLUSIVE means the available architecture evidence was insufficient to determine the property. It is not a
        failure.
      </p>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Test</th>
              <th>Status</th>
              <th>Observations</th>
              <th>Coverage</th>
              <th>Evidence</th>
            </tr>
          </thead>
          <tbody>
            {results.map((result) => (
              <tr key={result.id} onClick={() => onSelect(result)}>
                <td>{result.test}</td>
                <td>
                  <span className={`badge result-${result.status.toLowerCase()}`}>
                    {formatTestStatus(result.status)}
                  </span>
                </td>
                <td>{result.observations.join("; ") || "—"}</td>
                <td>{result.coverage == null ? "—" : result.coverage.toFixed(2)}</td>
                <td>{result.evidence.join(", ") || "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
