import { Graph, layout } from "@dagrejs/dagre";
import { MarkerType, Position, ReactFlow, type Edge, type Node } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import type { AttackPath } from "../../api/client";

const NODE_WIDTH = 190;
const NODE_HEIGHT = 56;

/** Graph view of one path (secondary to the step list). Observed edges are solid, inferred
 * ones dashed, and every edge also carries its kind and provenance as text. */
export default function PathGraph({ path }: { path: AttackPath }) {
  const g = new Graph();
  g.setGraph({ rankdir: "LR", nodesep: 40, ranksep: 200 });
  g.setDefaultEdgeLabel(() => ({}));
  for (const node of path.nodes) g.setNode(node.key, { width: NODE_WIDTH, height: NODE_HEIGHT });
  for (const step of path.steps) g.setEdge(step.edge.source, step.edge.target);
  layout(g);

  const nodes: Node[] = path.nodes.map((n) => {
    const pos = g.node(n.key);
    return {
      id: n.key,
      position: { x: pos.x - NODE_WIDTH / 2, y: pos.y - NODE_HEIGHT / 2 },
      // Left-to-right layout: edges leave on the right and enter on the left.
      sourcePosition: Position.Right,
      targetPosition: Position.Left,
      data: { label: `${n.label}\n(${n.kind.replace("_", " ")})` },
      style: {
        width: NODE_WIDTH,
        whiteSpace: "pre-line",
        fontSize: 12,
        border: "1px solid currentColor",
      },
    };
  });
  const edges: Edge[] = path.steps.map((step) => {
    const observed = step.edge.provenance === "observed";
    return {
      id: step.edge.key,
      source: step.edge.source,
      target: step.edge.target,
      label: `${observed ? "●" : "◇"} ${step.edge.kind} · ${observed ? "observed" : "inferred"}`,
      style: { strokeWidth: 2, strokeDasharray: observed ? undefined : "6 4" },
      markerEnd: { type: MarkerType.ArrowClosed },
      labelStyle: { fontSize: 11 },
      labelBgPadding: [4, 2],
      labelBgStyle: { fill: "#ffffff" },
    };
  });

  return (
    <figure className="mt-3">
      <div className="h-80 rounded-md border border-border bg-surface">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          fitView
          nodesDraggable={false}
          nodesConnectable={false}
          elementsSelectable={false}
          proOptions={{ hideAttribution: true }}
        />
      </div>
      <figcaption className="mt-1 text-xs text-muted">
        Graph view of the steps above (solid = observed, dashed = inferred). The step list is the
        complete, accessible version.
      </figcaption>
    </figure>
  );
}
