import { useMDXComponents as getThemeComponents } from 'nextra-theme-docs'
import Img from './components/Img'

const themeComponents = getThemeComponents()

export function useMDXComponents(components) {
    return {
        ...themeComponents,
        Img,
        ...components,
    }
}
