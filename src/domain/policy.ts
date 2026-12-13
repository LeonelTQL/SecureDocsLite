export const roles = ['administrador', 'gerente', 'empleado'] as const;
export const classes = ['interno', 'confidencial'] as const;
export type Role = typeof roles[number];
export type Classification = typeof classes[number];

export interface Actor {
  id: number;
  username: string;
  role: Role;
  department: string;
}

export interface DocumentMetadata {
  id: string;
  filename: string;
  owner: number;
  department: string;
  classification: Classification;
  created: Date;
}

export function canRead(actor: Actor, document: DocumentMetadata, explicit: boolean): boolean {
  return explicit || (
    actor.role === 'empleado' &&
    actor.department === document.department &&
    (actor.id === document.owner || document.classification === 'interno')
  );
}
