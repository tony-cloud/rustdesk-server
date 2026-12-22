/// <reference types="vite/client" />

import { apiRequest } from '@/utilities/http'

export const DEFAULT_COLOR = '#007ACC'
export const DEFAULT_TITLE = 'TcDesk'
export const DEFAULT_LOGO = `${import.meta.env.BASE_URL.replace(/\/$/, '')}/tonycloud.png`

export interface Branding {
  tenant_guid: string | null
  web_title: string
  client_title: string
  accent_color: string
  logo_png: string | null
}

export type BrandUpdate = Omit<Branding, 'tenant_guid' | 'logo_png'> & { logo_png?: string | null }

export function validColor(color: unknown): color is string {
  return typeof color === 'string' && /^#[0-9a-f]{6}$/i.test(color)
}

export function validTitle(value: string): boolean {
  return typeof value === 'string' && [...value.trim()].length <= 64 &&
    !/[\p{Cc}\u061C\u200E\u200F\u2028-\u202E\u2066-\u2069]/u.test(value)
}

export function logoUrl(png?: string | null): string {
  return png ? `data:image/png;base64,${png}` : DEFAULT_LOGO
}

export async function requestBranding(tenant: string | null, data?: BrandUpdate): Promise<Branding> {
  const response = await apiRequest<Branding>(data ? 'put' : 'get', '/api/branding', {
    params: tenant ? { tenant_guid: tenant } : undefined,
    data,
    redirect: 'error',
  })
  const brand = response.data
  if ((tenant && brand.tenant_guid !== tenant) || !validColor(brand.accent_color) ||
      !validTitle(brand.web_title) || !validTitle(brand.client_title) ||
      !(brand.logo_png === null || (typeof brand.logo_png === 'string' && brand.logo_png.startsWith('iVBORw0KGgo')))) {
    throw new Error('Invalid branding response')
  }
  return brand
}

// WCAG relative luminance for sRGB. Keep the requested fill, with a separate darker tone for text.
export function palette(color: string) {
  const fill = validColor(color) ? color : DEFAULT_COLOR
  const rgb = [1, 3, 5].map(i => parseInt(fill.slice(i, i + 2), 16))
  function luminance(channels: number[]) {
    const [r, g, b] = channels.map(n => n / 255).map(n => n <= 0.04045 ? n / 12.92 : ((n + 0.055) / 1.055) ** 2.4)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b
  }
  const brightness = luminance(rgb)
  const hover = rgb.map(n => Math.round(n * 0.85 + (brightness < 0.04 ? 38 : 0)))
  let link = rgb
  while (luminance(link) > 0.13) link = link.map(n => Math.floor(n * 0.94))
  return {
    '--brand': fill,
    '--brand-chart': brightness > 0.3 ? `rgb(${link.join(' ')})` : fill,
    '--brand-on': brightness > 0.183 ? '#000' : '#fff',
    '--brand-hover': `rgb(${hover.join(' ')})`,
    '--brand-on-hover': luminance(hover) > 0.183 ? '#000' : '#fff',
    '--brand-link': `rgb(${link.join(' ')})`,
  }
}
