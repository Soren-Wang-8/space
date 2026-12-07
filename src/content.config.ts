import { defineCollection, z } from 'astro:content';
import { glob } from 'astro/loaders';

const life = defineCollection({
  loader: glob({ pattern: '**/*.md', base: './src/content/life' }),
  schema: z.object({
    title: z.string(),
    date: z.string(),
    location: z.string(),
    album: z.string(),
    image: z.string(),
    imageWidth: z.number(),
    imageHeight: z.number(),
    imageAlt: z.string(),
    slot: z.string(),
    featured: z.boolean().default(false),
    caption: z.string(),
  }),
});

const projects = defineCollection({
  loader: glob({ pattern: '**/*.md', base: './src/content/projects' }),
  schema: z.object({
    title: z.string(),
    year: z.string(),
    status: z.enum(['Ongoing', 'Concluded', 'Experiment']),
    summary: z.string(),
    context: z.string(),
    process: z.string(),
    results: z.string(),
    reflection: z.string(),
    featured: z.boolean().default(false),
  }),
});

const archive = defineCollection({
  loader: glob({ pattern: '**/*.md', base: './src/content/archive' }),
  schema: z.object({
    title: z.string(),
    date: z.string(),
    kind: z.enum(['Note', 'Thought', 'Excerpt', 'Link', 'Code']),
    summary: z.string(),
    url: z.string().url().optional(),
    code: z.string().optional(),
    language: z.string().optional(),
  }),
});

export const collections = { life, projects, archive };
