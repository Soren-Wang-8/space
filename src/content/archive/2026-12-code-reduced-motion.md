---
title: "Solar altitude at first light"
date: "2026-12-01"
kind: "Code"
summary: "Small spherical-astronomy helper estimating when morning light clears a courtyard wall."
language: "js"
code: |
  function solarSine(latRad, declRad, hourAngleRad) {
    return (
      Math.sin(latRad) * Math.sin(declRad) +
      Math.cos(latRad) * Math.cos(declRad) * Math.cos(hourAngleRad)
    );
  }
---

Notebook snippet from the Daylight Color Index study.
