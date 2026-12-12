import { Lock } from "lucide-react";

export default function App() {
  return (
    <main className="flex min-h-screen items-center justify-center bg-neutral-950 text-neutral-100">
      <div className="flex flex-col items-center gap-3">
        <Lock className="h-10 w-10" aria-hidden />
        <h1 className="text-2xl font-semibold">Crypto App</h1>
        <p className="text-sm text-neutral-400">
          Memory-safe Rust crypto engine — UI wiring follows the core scaffold.
        </p>
      </div>
    </main>
  );
}
