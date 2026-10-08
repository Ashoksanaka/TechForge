import type { SecurityTest } from "../types/analysis";
import { formatTestStatus } from "../utils/format";

type Props = {
  tests: SecurityTest[];
  selectedId: string | null;
  onSelect: (test: SecurityTest) => void;
};

export function TestsPanel({ tests, selectedId, onSelect }: Props) {
  return (
    <section>
      <p className="muted">
        {tests.length} security test specifications · 0 executed. Status NOT RUN means the specification has not been
        executed.
      </p>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Threat</th>
              <th>Type</th>
              <th>Target</th>
              <th>Objective</th>
              <th>Expected behavior</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {tests.map((test) => (
              <tr
                key={test.id}
                className={selectedId === test.id ? "selected" : undefined}
                onClick={() => onSelect(test)}
              >
                <td>{test.id}</td>
                <td>{test.threat}</td>
                <td>{test.type}</td>
                <td>{test.target}</td>
                <td>{test.objective}</td>
                <td>{test.expected_behavior}</td>
                <td>
                  <span className="badge not-run">{formatTestStatus(test.status)}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
