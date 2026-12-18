"use client";

import { useState, useRef, useEffect } from "react";
import { useRouter, usePathname } from "next/navigation";
import { Bookmark, Trash2, Plus } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import {
  createSavedView,
  deleteSavedView,
  type SavedViewDto,
  type SavedViewFilters,
} from "@/lib/actions/saved-views";

export interface SavedViewsControlProps {
  initialViews?: SavedViewDto[];
  currentFilters: SavedViewFilters;
}

export default function SavedViewsControl({
  initialViews = [],
  currentFilters,
}: SavedViewsControlProps) {
  const router = useRouter();
  const pathname = usePathname();

  const [views, setViews] = useState<SavedViewDto[]>(initialViews);
  const [dropdownOpen, setDropdownOpen] = useState(false);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [viewName, setViewName] = useState("");
  const [isSaving, setIsSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const dropdownRef = useRef<HTMLDivElement>(null);

  // Sync if initialViews updates from server
  const [prevInitialViews, setPrevInitialViews] = useState(initialViews);
  if (initialViews !== prevInitialViews) {
    setPrevInitialViews(initialViews);
    setViews(initialViews);
  }

  // Close dropdown when clicking outside
  useEffect(() => {
    function handleClickOutside(event: MouseEvent) {
      if (dropdownRef.current && !dropdownRef.current.contains(event.target as Node)) {
        setDropdownOpen(false);
      }
    }
    if (dropdownOpen) {
      document.addEventListener("mousedown", handleClickOutside);
    }
    return () => {
      document.removeEventListener("mousedown", handleClickOutside);
    };
  }, [dropdownOpen]);

  const applyView = (filters: SavedViewFilters) => {
    const params = new URLSearchParams();

    if (filters.severity && filters.severity.length > 0) {
      for (const s of filters.severity) params.append("severity", s);
    }
    if (filters.confidence && filters.confidence.length > 0) {
      for (const c of filters.confidence) params.append("confidence", c);
    }
    if (filters.type && filters.type.length > 0) {
      for (const t of filters.type) params.append("type", t);
    }
    if (filters.status && filters.status.length > 0) {
      for (const st of filters.status) params.append("status", st);
    }
    if (filters.category && filters.category.length > 0) {
      for (const cat of filters.category) params.append("category", cat);
    }
    if (filters.repositoryId) {
      params.set("repo", filters.repositoryId);
    }
    if (filters.search) {
      params.set("q", filters.search);
    }
    if (filters.from) {
      params.set("from", filters.from);
    }
    if (filters.to) {
      params.set("to", filters.to);
    }
    if (filters.sort && filters.sort !== "newest") {
      params.set("sort", filters.sort);
    }
    if (filters.assignee) {
      params.set("assignee", filters.assignee);
    }

    setDropdownOpen(false);
    const query = params.toString();
    router.replace(query ? `${pathname}?${query}` : pathname, { scroll: false });
  };

  const handleSave = async () => {
    const trimmed = viewName.trim();
    if (!trimmed) {
      setError("Please provide a name for this view.");
      return;
    }

    setIsSaving(true);
    setError(null);

    try {
      const saved = await createSavedView({
        name: trimmed,
        filters: currentFilters,
      });

      setViews((prev) => {
        const withoutOld = prev.filter((v) => v.name.toLowerCase() !== trimmed.toLowerCase());
        return [saved, ...withoutOld];
      });

      setViewName("");
      setDialogOpen(false);
    } catch (err: any) {
      setError(err?.message || "Failed to save view");
    } finally {
      setIsSaving(false);
    }
  };

  const handleDelete = async (id: string) => {
    try {
      await deleteSavedView(id);
      setViews((prev) => prev.filter((v) => v.id !== id));
    } catch (err: any) {
      console.error("Failed to delete saved view:", err);
    }
  };

  return (
    <div className="relative flex flex-wrap items-center gap-2" ref={dropdownRef}>
      {/* Dropdown toggle */}
      <Button
        variant="outline"
        size="sm"
        onClick={() => setDropdownOpen((prev) => !prev)}
        className="gap-1.5 font-mono text-xs border-white/10 hover:border-primary/40 bg-white/5 min-h-[44px]"
        aria-label="Saved views"
        aria-expanded={dropdownOpen}
      >
        <Bookmark className="h-3.5 w-3.5 text-primary" aria-hidden="true" />
        <span>Saved views</span>
        {views.length > 0 && (
          <Badge
            variant="secondary"
            className="ml-1 h-4 px-1.5 text-[10px] bg-primary/20 text-primary"
          >
            {views.length}
          </Badge>
        )}
      </Button>

      {/* Dropdown Menu */}
      {dropdownOpen && (
        <div className="absolute left-0 sm:left-auto sm:right-0 top-full mt-2 w-[min(280px,calc(100vw-2rem))] z-50 rounded-xl border border-border bg-popover text-popover-foreground p-2 shadow-2xl backdrop-blur-xl animate-in fade-in-50 zoom-in-95">
          <div className="px-2 py-1 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
            Saved Filter Views
          </div>
          <div className="my-1 border-t border-border" />

          {views.length === 0 ? (
            <div className="p-3 text-center text-xs text-muted-foreground">
              No saved views yet. Apply desired filters and click &quot;Save view&quot;.
            </div>
          ) : (
            <div className="max-h-[240px] overflow-y-auto space-y-0.5 p-1">
              {views.map((v) => (
                <div
                  key={v.id}
                  className="flex items-center justify-between px-2 py-1.5 hover:bg-foreground/5 rounded-md text-xs group transition-colors"
                >
                  <button
                    type="button"
                    onClick={() => applyView(v.filters)}
                    className="flex-1 text-left truncate font-medium hover:text-primary transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary rounded-sm"
                    title={`Apply filter "${v.name}"`}
                  >
                    {v.name}
                  </button>
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      handleDelete(v.id);
                    }}
                    className="text-muted-foreground hover:text-red-700 dark:hover:text-red-400 opacity-60 group-hover:opacity-100 focus:opacity-100 p-1 rounded transition-opacity focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-destructive min-h-[44px] min-w-[44px] inline-flex items-center justify-center"
                    title={`Delete "${v.name}"`}
                    aria-label={`Delete saved view ${v.name}`}
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Save View Modal Dialog */}
      <Dialog
        open={dialogOpen}
        onOpenChange={(nextOpen) => {
          setDialogOpen(nextOpen);
          if (nextOpen) {
            setError(null);
            setViewName("");
          }
        }}
      >
        <DialogTrigger asChild>
          <Button
            variant="outline"
            size="sm"
            className="gap-1.5 font-mono text-xs border-white/10 hover:border-primary/40 bg-white/5 min-h-[44px]"
            aria-label="Save view (save current view)"
          >
            <Plus className="h-3.5 w-3.5 text-primary" aria-hidden="true" />
            <span>Save view</span>
          </Button>
        </DialogTrigger>
        <DialogContent className="sm:max-w-[425px]">
          <DialogHeader>
            <DialogTitle>Save Current View</DialogTitle>
            <DialogDescription>
              Name this filter set to reload or apply it anytime. Saved views are private to your
              account.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2 py-2">
            <Input
              placeholder="e.g. Open HIGH findings in repo X"
              value={viewName}
              onChange={(e) => setViewName(e.target.value)}
              maxLength={80}
              aria-label="View name"
              className="text-sm"
              autoFocus
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  handleSave();
                }
              }}
            />
            {error && (
              <p className="text-xs text-red-700 dark:text-red-400" role="alert">
                {error}
              </p>
            )}
          </div>
          <DialogFooter>
            <Button variant="ghost" size="sm" onClick={() => setDialogOpen(false)}>
              Cancel
            </Button>
            <Button size="sm" disabled={isSaving || !viewName.trim()} onClick={handleSave}>
              {isSaving ? "Saving…" : "Save view"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
