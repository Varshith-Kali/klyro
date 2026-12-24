import type { ReactNode } from "react";

export function WorkflowHeader({ title, description, action }: {
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <header className="workflow-header">
      <div>
        <h1>{title}</h1>
        <p>{description}</p>
      </div>
      {action && <div className="workflow-header-action">{action}</div>}
    </header>
  );
}
