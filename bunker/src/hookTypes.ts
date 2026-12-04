// What App.tsx's hooks share.
import type { Dispatch, RefObject, SetStateAction } from 'react';
import type { ViewName } from './types';

export type SetView = Dispatch<SetStateAction<ViewName>>;
export type PostToParent = (msg: Record<string, unknown>) => void;
export type ShowError = (msg: string, detail?: string, code?: string) => void;
export type SecretKeyRef = RefObject<Uint8Array | null>;
