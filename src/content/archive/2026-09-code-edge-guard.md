---
title: "Sampling horizonhue from raw sky frames"
date: "2026-09-14"
kind: "Code"
summary: "Averaging a narrow strip five degrees above the horizon to avoid glare near the sun."
language: "ts"
code: |
  export function horizonBandRows(height: number): [number, number] {
    const top = Math.floor(height * 0.62);
    const bottom = Math.floor(height * 0.68);
    return [top, bottom];
  }
---

Notebook snippet from autumn sky measurements.
