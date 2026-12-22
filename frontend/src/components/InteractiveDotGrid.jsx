import { useEffect, useRef } from 'react'

const DOT_SPACING = 24
const BASE_RADIUS = 1.2
const MAX_RADIUS = 2.4
const INFLUENCE_RADIUS = 160
const MAX_PUSH = 20
const PUSH_EXPONENT = 1.35
const EASE = 0.14
const BASE_ALPHA = 0.22
const PEAK_CYAN_ALPHA = 0.5

export default function InteractiveDotGrid() {
  const canvasRef = useRef(null)

  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas) return undefined

    const ctx = canvas.getContext('2d')
    if (!ctx) return undefined

    const motionQuery = window.matchMedia('(prefers-reduced-motion: reduce)')
    let reducedMotion = motionQuery.matches

    let width = 0
    let height = 0
    let dpr = 1
    let rafId = null
    let dots = []

    let mouseX = -9999
    let mouseY = -9999

    const buildGrid = () => {
      const nextDots = []
      const offsetX = (width % DOT_SPACING) / 2
      const offsetY = (height % DOT_SPACING) / 2
      for (let y = offsetY; y <= height + DOT_SPACING; y += DOT_SPACING) {
        for (let x = offsetX; x <= width + DOT_SPACING; x += DOT_SPACING) {
          nextDots.push({ baseX: x, baseY: y, x, y })
        }
      }
      dots = nextDots
    }

    const resize = () => {
      dpr = Math.min(window.devicePixelRatio || 1, 2)
      width = window.innerWidth
      height = window.innerHeight
      canvas.width = Math.floor(width * dpr)
      canvas.height = Math.floor(height * dpr)
      canvas.style.width = `${width}px`
      canvas.style.height = `${height}px`
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
      buildGrid()
    }

    const drawStatic = () => {
      ctx.clearRect(0, 0, width, height)
      ctx.fillStyle = `rgba(148, 163, 184, ${BASE_ALPHA})`
      ctx.beginPath()
      for (let i = 0; i < dots.length; i += 1) {
        const dot = dots[i]
        ctx.moveTo(dot.baseX + BASE_RADIUS, dot.baseY)
        ctx.arc(dot.baseX, dot.baseY, BASE_RADIUS, 0, Math.PI * 2)
      }
      ctx.fill()
    }

    const drawFrame = () => {
      if (reducedMotion) {
        drawStatic()
        rafId = null
        return
      }

      ctx.clearRect(0, 0, width, height)

      const influenceSq = INFLUENCE_RADIUS * INFLUENCE_RADIUS
      const highlighted = []

      // Batch resting dots into a single canvas fill pass for consistent 60fps performance.
      ctx.fillStyle = `rgba(148, 163, 184, ${BASE_ALPHA})`
      ctx.beginPath()

      for (let i = 0; i < dots.length; i += 1) {
        const dot = dots[i]
        const dx = dot.baseX - mouseX
        const dy = dot.baseY - mouseY
        const distSq = dx * dx + dy * dy

        let targetX = dot.baseX
        let targetY = dot.baseY
        let t = 0

        if (distSq < influenceSq) {
          const dist = Math.sqrt(distSq)
          const safeDist = Math.max(dist, 0.001)
          t = 1 - dist / INFLUENCE_RADIUS
          const push = Math.pow(t, PUSH_EXPONENT) * MAX_PUSH
          targetX = dot.baseX + (dx / safeDist) * push
          targetY = dot.baseY + (dy / safeDist) * push
        }

        dot.x += (targetX - dot.x) * EASE
        dot.y += (targetY - dot.y) * EASE

        if (t > 0.01) {
          highlighted.push(dot.x, dot.y, t)
        } else {
          ctx.moveTo(dot.x + BASE_RADIUS, dot.y)
          ctx.arc(dot.x, dot.y, BASE_RADIUS, 0, Math.PI * 2)
        }
      }

      ctx.fill()

      for (let i = 0; i < highlighted.length; i += 3) {
        const x = highlighted[i]
        const y = highlighted[i + 1]
        const t = highlighted[i + 2]
        const radius = BASE_RADIUS + (MAX_RADIUS - BASE_RADIUS) * t
        const r = Math.round(148 + (34 - 148) * t)
        const g = Math.round(163 + (211 - 163) * t)
        const b = Math.round(184 + (238 - 184) * t)
        const alpha = BASE_ALPHA + (PEAK_CYAN_ALPHA - BASE_ALPHA) * t
        ctx.fillStyle = `rgba(${r}, ${g}, ${b}, ${alpha.toFixed(3)})`
        ctx.beginPath()
        ctx.arc(x, y, radius, 0, Math.PI * 2)
        ctx.fill()
      }

      rafId = window.requestAnimationFrame(drawFrame)
    }

    const handleMouseMove = (event) => {
      mouseX = event.clientX
      mouseY = event.clientY
    }

    const resetPointer = () => {
      mouseX = -9999
      mouseY = -9999
    }

    const handleResize = () => {
      resize()
      if (reducedMotion) {
        drawStatic()
      }
    }

    const handleMotionChange = (event) => {
      reducedMotion = event.matches
      if (reducedMotion) {
        if (rafId !== null) {
          window.cancelAnimationFrame(rafId)
          rafId = null
        }
        drawStatic()
      } else if (rafId === null) {
        rafId = window.requestAnimationFrame(drawFrame)
      }
    }

    resize()
    if (reducedMotion) {
      drawStatic()
    } else {
      rafId = window.requestAnimationFrame(drawFrame)
    }

    window.addEventListener('mousemove', handleMouseMove, { passive: true })
    document.documentElement.addEventListener('mouseleave', resetPointer)
    window.addEventListener('blur', resetPointer)
    window.addEventListener('resize', handleResize, { passive: true })
    if (motionQuery.addEventListener) {
      motionQuery.addEventListener('change', handleMotionChange)
    }

    return () => {
      if (rafId !== null) {
        window.cancelAnimationFrame(rafId)
      }
      window.removeEventListener('mousemove', handleMouseMove)
      document.documentElement.removeEventListener('mouseleave', resetPointer)
      window.removeEventListener('blur', resetPointer)
      window.removeEventListener('resize', handleResize)
      if (motionQuery.removeEventListener) {
        motionQuery.removeEventListener('change', handleMotionChange)
      }
    }
  }, [])

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-0"
    />
  )
}
