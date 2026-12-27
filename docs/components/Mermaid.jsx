'use client'

import { useEffect, useId, useRef, useState } from 'react'
import { usePathname } from 'next/navigation'

const LABELS = {
    en: {
        expand: 'Expand diagram',
        expandShort: 'Expand',
        dialogLabel: 'Expanded Mermaid diagram',
        zoomOut: 'Zoom out',
        zoomIn: 'Zoom in',
        reset: 'Reset zoom',
        close: 'Close',
        hint: 'Drag to pan · Scroll to zoom · Esc to close',
    },
    fr: {
        expand: 'Agrandir le diagramme',
        expandShort: 'Agrandir',
        dialogLabel: 'Diagramme Mermaid agrandi',
        zoomOut: 'Zoom arrière',
        zoomIn: 'Zoom avant',
        reset: 'Réinitialiser',
        close: 'Fermer',
        hint: 'Glisser pour déplacer · Molette pour zoomer · Échap pour fermer',
    },
}

const MIN_ZOOM = 0.5
const MAX_ZOOM = 4
const ZOOM_STEP = 0.25

function clamp(value, min, max) {
    return Math.min(max, Math.max(min, value))
}

function isOutsideDialog(event, dialog) {
    const rect = dialog.getBoundingClientRect()
    return (
        event.clientX < rect.left ||
        event.clientX > rect.right ||
        event.clientY < rect.top ||
        event.clientY > rect.bottom
    )
}

export function Mermaid({ chart }) {
    const id = useId()
    const pathname = usePathname() || ''
    const dialogRef = useRef(null)
    const viewportRef = useRef(null)
    const dragRef = useRef(null)
    const pressedOutsideRef = useRef(false)
    const renderCountRef = useRef(0)

    const [svgData, setSvgData] = useState({ html: '', renderId: '' })
    const [zoom, setZoom] = useState(1)
    const [pan, setPan] = useState({ x: 0, y: 0 })
    const [isDragging, setIsDragging] = useState(false)

    const svg = svgData.html
    const modalSvg = svgData.renderId
        ? svgData.html.replaceAll(svgData.renderId, `${svgData.renderId}-modal`)
        : svgData.html

    const path = pathname.split(/[?#]/)[0]
    const locale = path === '/fr' || path.startsWith('/fr/') ? 'fr' : 'en'
    const labels = LABELS[locale]

    useEffect(() => {
        let cancelled = false
        const htmlElement = document.documentElement
        const mutationObserver = new MutationObserver(renderChart)
        mutationObserver.observe(htmlElement, { attributes: true, attributeFilter: ['class', 'data-theme'] })
        renderChart()

        return () => {
            cancelled = true
            mutationObserver.disconnect()
        }

        async function renderChart() {
            const isDarkTheme =
                htmlElement.classList.contains('dark') ||
                htmlElement.getAttribute('data-theme') === 'dark'

            const mermaidConfig = {
                startOnLoad: false,
                securityLevel: 'strict',
                fontFamily: 'inherit',
                themeCSS: 'margin: 0 auto;',
                theme: isDarkTheme ? 'dark' : 'default',
            }

            try {
                const { default: mermaid } = await import('mermaid')
                mermaid.initialize(mermaidConfig)
                renderCountRef.current += 1
                const renderId = `mermaid-${id.replaceAll(':', '')}-${renderCountRef.current}`
                const { svg: renderedSvg } = await mermaid.render(renderId, chart)
                if (!cancelled) {
                    setSvgData({ html: renderedSvg, renderId })
                }
            } catch (error) {
                console.error('Error while rendering mermaid', error)
            }
        }
    }, [chart, id])

    // Fallback light-dismiss for browsers without native <dialog closedby="any"> (e.g. Safari)
    useEffect(() => {
        const dialog = dialogRef.current
        if (!dialog || 'closedBy' in HTMLDialogElement.prototype) return

        const onPointerDown = (event) => {
            pressedOutsideRef.current = isOutsideDialog(event, dialog)
        }
        const onPointerUp = (event) => {
            if (pressedOutsideRef.current && isOutsideDialog(event, dialog)) {
                dialog.close()
            }
            pressedOutsideRef.current = false
        }

        dialog.addEventListener('pointerdown', onPointerDown)
        dialog.addEventListener('pointerup', onPointerUp)
        return () => {
            dialog.removeEventListener('pointerdown', onPointerDown)
            dialog.removeEventListener('pointerup', onPointerUp)
        }
    }, [])

    // Attach non-passive wheel listener so preventDefault() blocks viewport scrolling cleanly
    useEffect(() => {
        const viewport = viewportRef.current
        if (!viewport) return

        const onWheel = (event) => {
            event.preventDefault()
            const delta = event.deltaY < 0 ? ZOOM_STEP : -ZOOM_STEP
            setZoom((z) => clamp(Number((z + delta).toFixed(2)), MIN_ZOOM, MAX_ZOOM))
        }

        viewport.addEventListener('wheel', onWheel, { passive: false })
        return () => viewport.removeEventListener('wheel', onWheel)
    }, [])

    function resetView() {
        setZoom(1)
        setPan({ x: 0, y: 0 })
    }

    function openExpanded() {
        const dialog = dialogRef.current
        if (!dialog) return
        resetView()
        if (!dialog.open) {
            dialog.showModal()
        }
    }

    function closeExpanded() {
        dialogRef.current?.close()
    }

    function handlePointerDown(event) {
        if (event.button !== 0) return
        event.currentTarget.setPointerCapture?.(event.pointerId)
        dragRef.current = {
            startX: event.clientX,
            startY: event.clientY,
            origX: pan.x,
            origY: pan.y,
        }
        setIsDragging(true)
    }

    function handlePointerMove(event) {
        const drag = dragRef.current
        if (!drag) return
        setPan({
            x: drag.origX + (event.clientX - drag.startX),
            y: drag.origY + (event.clientY - drag.startY),
        })
    }

    function handlePointerUp(event) {
        if (!dragRef.current) return
        event.currentTarget.releasePointerCapture?.(event.pointerId)
        dragRef.current = null
        setIsDragging(false)
    }

    return (
        <div className="mermaid-wrapper">
            <button
                type="button"
                className="mermaid-expand-btn"
                onClick={openExpanded}
                aria-label={labels.expand}
                title={labels.expand}
                disabled={!svg}
            >
                <svg
                    width="14"
                    height="14"
                    viewBox="0 0 16 16"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="1.5"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    aria-hidden="true"
                >
                    <path d="M10 2h4v4M6 14H2v-4M14 2l-4.5 4.5M2 14l4.5-4.5" />
                </svg>
                <span>{labels.expandShort}</span>
            </button>

            <div
                className="mermaid-inline"
                dangerouslySetInnerHTML={{ __html: svg }}
            />

            <dialog
                ref={dialogRef}
                className="mermaid-dialog"
                closedby="any"
                aria-label={labels.dialogLabel}
            >
                <div className="mermaid-dialog-toolbar">
                    <div className="mermaid-dialog-controls">
                        <button
                            type="button"
                            className="mermaid-ctrl-btn"
                            onClick={() => setZoom((z) => clamp(Number((z - ZOOM_STEP).toFixed(2)), MIN_ZOOM, MAX_ZOOM))}
                            aria-label={labels.zoomOut}
                            title={labels.zoomOut}
                        >
                            −
                        </button>
                        <span className="mermaid-zoom-readout">{Math.round(zoom * 100)}%</span>
                        <button
                            type="button"
                            className="mermaid-ctrl-btn"
                            onClick={() => setZoom((z) => clamp(Number((z + ZOOM_STEP).toFixed(2)), MIN_ZOOM, MAX_ZOOM))}
                            aria-label={labels.zoomIn}
                            title={labels.zoomIn}
                        >
                            +
                        </button>
                        <button
                            type="button"
                            className="mermaid-ctrl-btn"
                            onClick={resetView}
                            aria-label={labels.reset}
                            title={labels.reset}
                        >
                            {labels.reset}
                        </button>
                    </div>

                    <button
                        type="button"
                        className="mermaid-ctrl-btn mermaid-close-btn"
                        onClick={closeExpanded}
                        aria-label={labels.close}
                        title={labels.close}
                        autoFocus
                    >
                        {labels.close}
                    </button>
                </div>

                <div
                    ref={viewportRef}
                    className={`mermaid-dialog-viewport${isDragging ? ' is-dragging' : ''}`}
                    onPointerDown={handlePointerDown}
                    onPointerMove={handlePointerMove}
                    onPointerUp={handlePointerUp}
                    onPointerCancel={handlePointerUp}
                >
                    <div
                        className="mermaid-dialog-canvas"
                        style={{
                            transform: `translate(${pan.x}px, ${pan.y}px) scale(${zoom})`,
                        }}
                        dangerouslySetInnerHTML={{ __html: modalSvg }}
                    />
                </div>

                <div className="mermaid-dialog-hint">{labels.hint}</div>
            </dialog>
        </div>
    )
}

export default Mermaid
