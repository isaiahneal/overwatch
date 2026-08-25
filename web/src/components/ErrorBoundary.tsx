import { Component, type ErrorInfo, type ReactNode } from 'react';
import { TriangleAlert } from 'lucide-react';

interface Props {
  children: ReactNode;
}

interface State {
  error?: Error;
}

export class ErrorBoundary extends Component<Props, State> {
  state: State = {};

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error('Overwatch console boundary', error, info.componentStack);
  }

  render(): ReactNode {
    if (this.state.error) {
      return (
        <main className="fatal-state">
          <TriangleAlert aria-hidden="true" />
          <p className="eyebrow">Console interrupted</p>
          <h1>The interface hit an unexpected state.</h1>
          <p>{this.state.error.message}</p>
          <button type="button" className="primary-button" onClick={() => window.location.reload()}>
            Reload console
          </button>
        </main>
      );
    }
    return this.props.children;
  }
}
