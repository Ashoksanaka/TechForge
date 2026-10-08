import type { AttackTree, AttackTreeNode } from "../types/analysis";

type Props = {
  trees: AttackTree[];
  selectedId: string | null;
  onSelect: (tree: AttackTree) => void;
};

export function TreesPanel({ trees, selectedId, onSelect }: Props) {
  return (
    <div className="tree-list">
      {trees.map((tree) => {
        const open = selectedId === tree.id;
        return (
          <article key={tree.id} className={open ? "tree-card open" : "tree-card"}>
            <button type="button" className="tree-header" onClick={() => onSelect(tree)}>
              <span>{tree.threat}</span>
              <span className="muted">
                goal {tree.root_goal} · confidence {tree.confidence.toFixed(2)} · feasibility{" "}
                {tree.feasibility_score.toFixed(2)} (not estimated when 0.00)
              </span>
            </button>
            {open ? <TreeBody tree={tree} /> : null}
          </article>
        );
      })}
    </div>
  );
}

function TreeBody({ tree }: { tree: AttackTree }) {
  const byId = new Map(tree.nodes.map((node) => [node.id, node]));
  const root = byId.get(tree.root_goal) ?? tree.nodes[0];
  if (!root) {
    return <p className="muted">No nodes.</p>;
  }
  return (
    <div className="tree-body">
      <TreeNodeView node={root} byId={byId} first />
    </div>
  );
}

function TreeNodeView({
  node,
  byId,
  first,
}: {
  node: AttackTreeNode;
  byId: Map<string, AttackTreeNode>;
  first?: boolean;
}) {
  return (
    <div className="tree-node">
      {first ? null : <div className="tree-flow">↓</div>}
      <div className="tree-node-line">
        <span className="badge node-type">{node.type.toUpperCase()}</span>
        {node.logic ? <span className="badge logic">{node.logic.toUpperCase()}</span> : null}
        <span>{node.text}</span>
      </div>
      {node.children.length > 0 ? (
        <div className="tree-children">
          {node.logic ? <div className="logic-join">{node.logic.toUpperCase()}</div> : null}
          {node.children.map((childId) => {
            const child = byId.get(childId);
            if (!child) {
              return (
                <div key={childId} className="muted">
                  {childId}
                </div>
              );
            }
            return <TreeNodeView key={childId} node={child} byId={byId} />;
          })}
        </div>
      ) : null}
    </div>
  );
}
