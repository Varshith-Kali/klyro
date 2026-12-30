import type { ReactNode } from "react";
import type { LucideIcon } from "lucide-react";

export function WorkflowHeader({ title, description, action, icon: Icon }: {
  icon: LucideIcon;
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <header className="workflow-header">
      <div className="workflow-intro">
        <span className="workflow-emblem" aria-hidden="true"><Icon size={26} strokeWidth={1.7} /></span>
        <div>
          <h1>{title}</h1>
          <p>{description}</p>
        </div>
      </div>
      {action && <div className="workflow-header-action">{action}</div>}
    </header>
  );
}
